import csv
import re
from datetime import datetime, time, timedelta
from decimal import Decimal

from django.contrib.auth.models import User
from django.db.models import (
    Count,
    DecimalField,
    Exists,
    ExpressionWrapper,
    F,
    OuterRef,
    Q,
    Sum,
    Value,
)
from django.db.models.functions import Coalesce
from django.http import HttpResponse
from django.utils import timezone

from .models import Customer, Invoice, InvoiceItem, Product

LOW_STOCK_THRESHOLD = 5

PERIOD_CHOICES = [
    ("all", "All Time"),
    ("today", "Today"),
    ("7d", "Last 7 Days"),
    ("30d", "Last 30 Days"),
    ("month", "This Month"),
    ("last_month", "Last Month"),
    ("custom", "Custom Range"),
]

REPORT_TYPES = {
    "sales": "Sales & Invoices Report",
    "gst": "GST Tax Summary Report",
    "products": "Product Performance & Inventory Report",
    "customers": "Customer Billing Ledger Report",
}

OUTPUT_FORMAT_CHOICES = [
    ("preview", "On-Screen Report"),
    ("csv", "Download CSV"),
    ("pdf", "Download PDF"),
]

_ZERO = Decimal("0.00")
_MONEY_FIELD = DecimalField(max_digits=14, decimal_places=2)


def _safe_csv_cell(value):
    """Prevent spreadsheet formula injection while preserving numeric and empty values."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_iso_date(raw_value):
    """Parse a strict YYYY-MM-DD string into a date object, or return None if blank."""
    if not raw_value:
        return None
    cleaned = raw_value.strip()
    if not _ISO_DATE_RE.match(cleaned):
        raise ValueError("Invalid date format. Use YYYY-MM-DD.")
    return datetime.strptime(cleaned, "%Y-%m-%d").date()


def _format_date_range_label(period, start_date, end_date, has_date_error=False):
    """Build a human-readable label for the selected reporting date range."""
    if has_date_error:
        return "Invalid Date Range"
    if start_date and end_date:
        if start_date == end_date:
            return start_date.strftime("%d %b %Y")
        return f"{start_date.strftime('%d %b %Y')} - {end_date.strftime('%d %b %Y')}"
    if start_date:
        return f"From {start_date.strftime('%d %b %Y')}"
    if end_date:
        return f"Up to {end_date.strftime('%d %b %Y')}"
    return dict(PERIOD_CHOICES).get(period, "All Time")


def parse_report_filters(params=None):
    """
    Parse and validate query parameters for invoice and admin reports.
    Returns a normalized filter dict with `filter_errors`.
    """
    params = params or {}
    raw_period = (params.get("period") or "").strip().lower()
    raw_start = (params.get("start_date") or "").strip()
    raw_end = (params.get("end_date") or "").strip()
    raw_status = (params.get("status") or "").strip()
    raw_customer = (params.get("customer") or "").strip()
    raw_category = (params.get("category") or "").strip()
    search_query = (params.get("search") or "").strip()
    raw_report_type = (params.get("report_type") or params.get("type") or "sales").strip().lower()
    raw_output_format = (params.get("output_format") or "preview").strip().lower()

    filter_errors = []
    has_date_error = False
    valid_periods = {choice[0] for choice in PERIOD_CHOICES}
    if raw_period and raw_period not in valid_periods:
        filter_errors.append(f"Invalid date range preset '{raw_period}'.")
        has_date_error = True
        period = "all"
    else:
        period = raw_period if raw_period in valid_periods else "all"

    today = timezone.localdate()
    start_date = None
    end_date = None

    if period == "today":
        start_date = today
        end_date = today
    elif period == "7d":
        start_date = today - timedelta(days=6)
        end_date = today
    elif period == "30d":
        start_date = today - timedelta(days=29)
        end_date = today
    elif period == "month":
        start_date = today.replace(day=1)
        end_date = today
    elif period == "last_month":
        first_of_this_month = today.replace(day=1)
        last_of_prev_month = first_of_this_month - timedelta(days=1)
        start_date = last_of_prev_month.replace(day=1)
        end_date = last_of_prev_month
    elif period == "custom" or raw_start or raw_end:
        period = "custom"
        if not raw_start and not raw_end:
            filter_errors.append(
                "Please select at least a From Date or To Date for a custom date range."
            )
            has_date_error = True
        try:
            start_date = _parse_iso_date(raw_start)
        except ValueError:
            filter_errors.append("Invalid From Date format. Use YYYY-MM-DD.")
            has_date_error = True
        try:
            end_date = _parse_iso_date(raw_end)
        except ValueError:
            filter_errors.append("Invalid To Date format. Use YYYY-MM-DD.")
            has_date_error = True

        if start_date and end_date and start_date > end_date:
            filter_errors.append("From Date cannot be later than To Date.")
            has_date_error = True

        if has_date_error:
            start_date = None
            end_date = None

    valid_statuses = {choice[0] for choice in Invoice.PAYMENT_STATUS_CHOICES}
    status = raw_status if raw_status in valid_statuses else ""
    if raw_status and not status:
        filter_errors.append(f"Ignored unrecognized payment status '{raw_status}'.")

    customer_id = None
    customer_obj = None
    if raw_customer:
        if raw_customer.isdigit():
            customer_obj = Customer.objects.filter(id=int(raw_customer)).first()
            if customer_obj:
                customer_id = customer_obj.id
            else:
                filter_errors.append("Selected customer was not found.")
        else:
            filter_errors.append("Invalid customer selection.")

    valid_categories = {choice[0] for choice in Product.CATEGORY_CHOICES}
    category = raw_category if raw_category in valid_categories else ""
    if raw_category and not category:
        filter_errors.append(f"Ignored unrecognized product category '{raw_category}'.")

    report_type = raw_report_type if raw_report_type in REPORT_TYPES else "sales"
    valid_formats = {choice[0] for choice in OUTPUT_FORMAT_CHOICES}
    output_format = raw_output_format if raw_output_format in valid_formats else "preview"

    return {
        "period": period,
        "start_date": start_date,
        "end_date": end_date,
        "start_date_str": start_date.isoformat() if start_date else raw_start,
        "end_date_str": end_date.isoformat() if end_date else raw_end,
        "date_range_label": _format_date_range_label(
            period, start_date, end_date, has_date_error=has_date_error
        ),
        "has_date_error": has_date_error,
        "status": status,
        "customer": str(customer_id) if customer_id else "",
        "customer_id": customer_id,
        "customer_name": customer_obj.name if customer_obj else "",
        "category": category,
        "search": search_query,
        "report_type": report_type,
        "output_format": output_format,
        "filter_errors": filter_errors,
    }


def _apply_date_bounds(queryset, start_date, end_date):
    """Apply timezone-aware inclusive date bounds on Invoice.invoice_date."""
    if start_date:
        start_dt = timezone.make_aware(datetime.combine(start_date, time.min))
        queryset = queryset.filter(invoice_date__gte=start_dt)
    if end_date:
        end_dt = timezone.make_aware(datetime.combine(end_date, time.max))
        queryset = queryset.filter(invoice_date__lte=end_dt)
    return queryset


def get_filtered_invoices(filters):
    """Return Invoice queryset filtered by date bounds, status, customer, category, and search."""
    if filters.get("has_date_error"):
        return Invoice.objects.none()

    queryset = (
        Invoice.objects.select_related("customer")
        .prefetch_related("items__product")
        .all()
        .order_by("-invoice_date")
    )
    queryset = _apply_date_bounds(
        queryset,
        filters.get("start_date"),
        filters.get("end_date"),
    )
    if filters.get("status"):
        queryset = queryset.filter(payment_status=filters["status"])
    if filters.get("customer_id"):
        queryset = queryset.filter(customer_id=filters["customer_id"])
    if filters.get("category"):
        category_items = InvoiceItem.objects.filter(
            invoice=OuterRef("pk"),
            product__category=filters["category"],
        )
        queryset = queryset.filter(Exists(category_items))
    search = filters.get("search")
    if search:
        queryset = queryset.filter(
            Q(invoice_number__icontains=search)
            | Q(customer__name__icontains=search)
            | Q(customer__phone__icontains=search)
            | Q(customer__email__icontains=search)
        )
    return queryset


def build_admin_report_data(params=None, invoice_limit=None):
    """
    Build all KPI summaries, status breakdowns, product/category sales,
    customer ledger totals, inventory alerts, and filtered invoice lists
    for the admin dashboard and dedicated reports views.
    """
    filters = parse_report_filters(params)
    invoices_qs = get_filtered_invoices(filters)
    active_invoices_qs = invoices_qs.exclude(payment_status="Cancelled")

    # Overall aggregates across filtered invoices
    invoice_totals = invoices_qs.aggregate(
        total_count=Count("id"),
        paid_count=Count("id", filter=Q(payment_status="Paid")),
        pending_count=Count("id", filter=Q(payment_status="Pending")),
        cancelled_count=Count("id", filter=Q(payment_status="Cancelled")),
        paid_revenue=Coalesce(
            Sum("grand_total", filter=Q(payment_status="Paid")),
            Value(_ZERO),
            output_field=_MONEY_FIELD,
        ),
        pending_revenue=Coalesce(
            Sum("grand_total", filter=Q(payment_status="Pending")),
            Value(_ZERO),
            output_field=_MONEY_FIELD,
        ),
        cancelled_amount=Coalesce(
            Sum("grand_total", filter=Q(payment_status="Cancelled")),
            Value(_ZERO),
            output_field=_MONEY_FIELD,
        ),
        active_billed=Coalesce(
            Sum("grand_total", filter=~Q(payment_status="Cancelled")),
            Value(_ZERO),
            output_field=_MONEY_FIELD,
        ),
        active_subtotal=Coalesce(
            Sum("subtotal", filter=~Q(payment_status="Cancelled")),
            Value(_ZERO),
            output_field=_MONEY_FIELD,
        ),
        active_gst=Coalesce(
            Sum("gst_amount", filter=~Q(payment_status="Cancelled")),
            Value(_ZERO),
            output_field=_MONEY_FIELD,
        ),
    )

    total_invoices = invoice_totals["total_count"] or 0
    paid_count = invoice_totals["paid_count"] or 0
    pending_count = invoice_totals["pending_count"] or 0
    cancelled_count = invoice_totals["cancelled_count"] or 0
    active_invoices_count = paid_count + pending_count

    billed_revenue = invoice_totals["active_billed"] or _ZERO
    paid_revenue = invoice_totals["paid_revenue"] or _ZERO
    pending_revenue = invoice_totals["pending_revenue"] or _ZERO
    cancelled_amount = invoice_totals["cancelled_amount"] or _ZERO
    subtotal_amount = invoice_totals["active_subtotal"] or _ZERO
    gst_collected = invoice_totals["active_gst"] or _ZERO

    average_invoice_value = (
        (billed_revenue / active_invoices_count).quantize(Decimal("0.01"))
        if active_invoices_count > 0
        else _ZERO
    )
    collection_rate = (
        round(float((paid_revenue / billed_revenue) * 100), 1)
        if billed_revenue > 0
        else 0.0
    )

    # Payment status breakdown with revenue/count percentages
    status_agg = {
        row["payment_status"]: row
        for row in invoices_qs.values("payment_status").annotate(
            count=Count("id"),
            subtotal=Coalesce(Sum("subtotal"), Value(_ZERO), output_field=_MONEY_FIELD),
            gst_amount=Coalesce(Sum("gst_amount"), Value(_ZERO), output_field=_MONEY_FIELD),
            grand_total=Coalesce(Sum("grand_total"), Value(_ZERO), output_field=_MONEY_FIELD),
        )
    }
    status_breakdown = []
    for status_key, status_label in Invoice.PAYMENT_STATUS_CHOICES:
        row = status_agg.get(status_key, {})
        count = row.get("count", 0)
        grand_total = row.get("grand_total", _ZERO)
        count_pct = round((count / total_invoices) * 100, 1) if total_invoices > 0 else 0.0
        status_breakdown.append(
            {
                "status": status_key,
                "label": status_label,
                "count": count,
                "subtotal": row.get("subtotal", _ZERO),
                "gst_amount": row.get("gst_amount", _ZERO),
                "grand_total": grand_total,
                "count_pct": count_pct,
            }
        )

    # Line items tied to active (Paid + Pending) filtered invoices
    items_qs = InvoiceItem.objects.filter(invoice__in=active_invoices_qs)
    if filters.get("category"):
        items_qs = items_qs.filter(product__category=filters["category"])

    # Top products sold
    top_products = list(
        items_qs.values(
            "product_id",
            "product__name",
            "product__category",
            "product__stock",
            "product__price",
        )
        .annotate(
            units_sold=Coalesce(Sum("quantity"), 0),
            tax_collected=Coalesce(Sum("gst_amount"), Value(_ZERO), output_field=_MONEY_FIELD),
            revenue=Coalesce(Sum("total_price"), Value(_ZERO), output_field=_MONEY_FIELD),
        )
        .order_by("-revenue", "-units_sold", "product__name")
    )

    # Category breakdown
    category_rows = list(
        items_qs.values("product__category")
        .annotate(
            units_sold=Coalesce(Sum("quantity"), 0),
            tax_collected=Coalesce(Sum("gst_amount"), Value(_ZERO), output_field=_MONEY_FIELD),
            revenue=Coalesce(Sum("total_price"), Value(_ZERO), output_field=_MONEY_FIELD),
        )
        .order_by("-revenue", "product__category")
    )
    total_category_revenue = sum((row["revenue"] for row in category_rows), _ZERO)
    category_breakdown = []
    for row in category_rows:
        rev = row["revenue"]
        share_pct = (
            round(float((rev / total_category_revenue) * 100), 1)
            if total_category_revenue > 0
            else 0.0
        )
        category_breakdown.append(
            {
                "category": row["product__category"],
                "units_sold": row["units_sold"],
                "tax_collected": row["tax_collected"],
                "revenue": rev,
                "share_pct": share_pct,
            }
        )

    # Customer billing ledger across matching invoices
    customer_ledger = list(
        invoices_qs.values(
            "customer_id",
            "customer__name",
            "customer__city",
            "customer__state",
            "customer__phone",
            "customer__email",
        )
        .annotate(
            invoice_count=Count("id"),
            paid_amount=Coalesce(
                Sum("grand_total", filter=Q(payment_status="Paid")),
                Value(_ZERO),
                output_field=_MONEY_FIELD,
            ),
            pending_amount=Coalesce(
                Sum("grand_total", filter=Q(payment_status="Pending")),
                Value(_ZERO),
                output_field=_MONEY_FIELD,
            ),
            total_billed=Coalesce(
                Sum("grand_total", filter=~Q(payment_status="Cancelled")),
                Value(_ZERO),
                output_field=_MONEY_FIELD,
            ),
        )
        .order_by("-total_billed", "-invoice_count", "customer__name")
    )

    # Inventory & catalog snapshot (respects category filter if supplied)
    products_catalog = Product.objects.all()
    if filters.get("category"):
        products_catalog = products_catalog.filter(category=filters["category"])

    inventory_stats = products_catalog.aggregate(
        total_products=Count("id"),
        total_stock_units=Coalesce(Sum("stock"), 0),
        low_stock_count=Count("id", filter=Q(stock__lte=LOW_STOCK_THRESHOLD)),
        out_of_stock_count=Count("id", filter=Q(stock=0)),
        inventory_value=Coalesce(
            Sum(
                ExpressionWrapper(
                    F("price") * F("stock"),
                    output_field=_MONEY_FIELD,
                )
            ),
            Value(_ZERO),
            output_field=_MONEY_FIELD,
        ),
    )

    low_stock_products = list(
        products_catalog.filter(stock__lte=LOW_STOCK_THRESHOLD).order_by("stock", "name")
    )

    # Full product performance table (includes products with 0 sales in period)
    sales_by_product = {row["product_id"]: row for row in top_products}
    product_performance = []
    for prod in products_catalog.order_by("name"):
        sale_info = sales_by_product.get(prod.id, {})
        product_performance.append(
            {
                "id": prod.id,
                "name": prod.name,
                "category": prod.category,
                "price": prod.price,
                "gst_rate": prod.gst_rate,
                "stock": prod.stock,
                "units_sold": sale_info.get("units_sold", 0),
                "tax_collected": sale_info.get("tax_collected", _ZERO),
                "revenue": sale_info.get("revenue", _ZERO),
            }
        )
    product_performance.sort(
        key=lambda item: (-item["revenue"], -item["units_sold"], item["name"].lower())
    )

    # Catalog & user totals
    total_customers = Customer.objects.count()
    total_distributors = User.objects.filter(is_superuser=False).count()

    filtered_invoices_list = (
        list(invoices_qs[:invoice_limit]) if invoice_limit else list(invoices_qs)
    )

    summary = {
        "total_invoices": total_invoices,
        "active_invoices_count": active_invoices_count,
        "paid_count": paid_count,
        "pending_count": pending_count,
        "cancelled_count": cancelled_count,
        "billed_revenue": billed_revenue,
        "paid_revenue": paid_revenue,
        "amount_collected": paid_revenue,
        "pending_revenue": pending_revenue,
        "cancelled_amount": cancelled_amount,
        "subtotal_amount": subtotal_amount,
        "gst_collected": gst_collected,
        "average_invoice_value": average_invoice_value,
        "collection_rate": collection_rate,
        "total_customers": total_customers,
        "total_distributors": total_distributors,
        "total_products": inventory_stats["total_products"] or 0,
        "total_stock_units": inventory_stats["total_stock_units"] or 0,
        "low_stock_count": inventory_stats["low_stock_count"] or 0,
        "out_of_stock_count": inventory_stats["out_of_stock_count"] or 0,
        "inventory_value": inventory_stats["inventory_value"] or _ZERO,
    }

    customer_choices = list(
        Customer.objects.order_by("name").values("id", "name", "phone")
    )

    return {
        "filters": filters,
        "summary": summary,
        "status_breakdown": status_breakdown,
        "top_products": top_products,
        "product_performance": product_performance,
        "category_breakdown": category_breakdown,
        "customer_ledger": customer_ledger,
        "low_stock_products": low_stock_products,
        "invoices": filtered_invoices_list,
        "period_choices": PERIOD_CHOICES,
        "payment_status_choices": Invoice.PAYMENT_STATUS_CHOICES,
        "category_choices": Product.CATEGORY_CHOICES,
        "customer_choices": customer_choices,
        "output_format_choices": OUTPUT_FORMAT_CHOICES,
        "low_stock_threshold": LOW_STOCK_THRESHOLD,
    }


def build_csv_response(report_type, report_data):
    """Stream an admin report dataset as a downloadable CSV HttpResponse."""
    normalized_type = (report_type or "sales").strip().lower()
    if normalized_type not in REPORT_TYPES:
        normalized_type = "sales"

    today_str = timezone.localdate().isoformat()
    filename = f"advance_billing_{normalized_type}_report_{today_str}.csv"

    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'

    writer = csv.writer(response)

    if normalized_type == "products":
        writer.writerow(
            [
                "Product ID",
                "Product Name",
                "Category",
                "Unit Price (Rs.)",
                "GST Rate (%)",
                "Current Stock",
                "Units Sold",
                "Tax Collected (Rs.)",
                "Sales Revenue (Rs.)",
            ]
        )
        for item in report_data["product_performance"]:
            writer.writerow(
                [
                    item["id"],
                    _safe_csv_cell(item["name"]),
                    _safe_csv_cell(item["category"]),
                    f"{item['price']:.2f}",
                    f"{item['gst_rate']:.2f}",
                    item["stock"],
                    item["units_sold"],
                    f"{item['tax_collected']:.2f}",
                    f"{item['revenue']:.2f}",
                ]
            )
    elif normalized_type == "customers":
        writer.writerow(
            [
                "Customer ID",
                "Customer Name",
                "Phone",
                "Email",
                "City",
                "State",
                "Total Invoices",
                "Paid Amount (Rs.)",
                "Pending Dues (Rs.)",
                "Total Billed (Rs.)",
            ]
        )
        for cust in report_data["customer_ledger"]:
            writer.writerow(
                [
                    cust["customer_id"],
                    _safe_csv_cell(cust["customer__name"]),
                    _safe_csv_cell(cust["customer__phone"]),
                    _safe_csv_cell(cust["customer__email"]),
                    _safe_csv_cell(cust["customer__city"]),
                    _safe_csv_cell(cust["customer__state"]),
                    cust["invoice_count"],
                    f"{cust['paid_amount']:.2f}",
                    f"{cust['pending_amount']:.2f}",
                    f"{cust['total_billed']:.2f}",
                ]
            )
    elif normalized_type == "gst":
        writer.writerow(
            [
                "Invoice Number",
                "Invoice Date",
                "Customer Name",
                "Payment Status",
                "Taxable Subtotal (Rs.)",
                "GST Amount (Rs.)",
                "Grand Total (Rs.)",
            ]
        )
        for inv in report_data["invoices"]:
            writer.writerow(
                [
                    _safe_csv_cell(inv.invoice_number),
                    inv.invoice_date.strftime("%Y-%m-%d %H:%M"),
                    _safe_csv_cell(inv.customer_name),
                    _safe_csv_cell(inv.payment_status),
                    f"{inv.subtotal:.2f}",
                    f"{inv.gst_amount:.2f}",
                    f"{inv.grand_total:.2f}",
                ]
            )
    else:
        # "sales" report
        writer.writerow(
            [
                "Invoice Number",
                "Invoice Date",
                "Customer Name",
                "Customer Phone",
                "Items Summary",
                "Subtotal (Rs.)",
                "GST Amount (Rs.)",
                "Grand Total (Rs.)",
                "Payment Status",
            ]
        )
        for inv in report_data["invoices"]:
            writer.writerow(
                [
                    _safe_csv_cell(inv.invoice_number),
                    inv.invoice_date.strftime("%Y-%m-%d %H:%M"),
                    _safe_csv_cell(inv.customer_name),
                    _safe_csv_cell(inv.customer.phone if inv.customer else ""),
                    _safe_csv_cell(inv.product_summary),
                    f"{inv.subtotal:.2f}",
                    f"{inv.gst_amount:.2f}",
                    f"{inv.grand_total:.2f}",
                    _safe_csv_cell(inv.payment_status),
                ]
            )

    return response


def build_pdf_response(report_type, report_data, download=True):
    """Render a filtered invoice/admin report dataset as a downloadable PDF HttpResponse."""
    from .utils import render_to_pdf

    normalized_type = (report_type or "sales").strip().lower()
    if normalized_type not in REPORT_TYPES:
        normalized_type = "sales"

    today_str = timezone.localdate().isoformat()
    filename = f"advance_billing_{normalized_type}_report_{today_str}.pdf"

    pdf_bytes = render_to_pdf(
        "invoice_report_pdf.html",
        {
            **report_data,
            "report_type": normalized_type,
            "report_title": REPORT_TYPES[normalized_type],
            "generated_at": timezone.localtime(timezone.now()),
        },
    )
    if not pdf_bytes:
        return None

    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    disposition = "attachment" if download else "inline"
    response["Content-Disposition"] = f'{disposition}; filename="{filename}"'
    return response
