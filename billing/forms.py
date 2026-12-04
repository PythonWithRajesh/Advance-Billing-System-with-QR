from django import forms

from .models import Customer, Invoice, Product
from .reports import OUTPUT_FORMAT_CHOICES, PERIOD_CHOICES, REPORT_TYPES


class InvoiceReportFilterForm(forms.Form):
    """
    Form for filtering invoices by date range, payment status, customer,
    product category, and search query, and selecting report output format.
    """

    period = forms.ChoiceField(
        choices=PERIOD_CHOICES,
        required=False,
        initial="all",
        label="Quick Range",
        widget=forms.Select(attrs={"class": "field-input", "id": "id_period"}),
    )
    start_date = forms.DateField(
        required=False,
        label="From Date",
        input_formats=["%Y-%m-%d"],
        error_messages={"invalid": "Invalid From Date format. Use YYYY-MM-DD."},
        widget=forms.DateInput(
            attrs={"type": "date", "class": "field-input", "id": "id_start_date"}
        ),
    )
    end_date = forms.DateField(
        required=False,
        label="To Date",
        input_formats=["%Y-%m-%d"],
        error_messages={"invalid": "Invalid To Date format. Use YYYY-MM-DD."},
        widget=forms.DateInput(
            attrs={"type": "date", "class": "field-input", "id": "id_end_date"}
        ),
    )
    status = forms.ChoiceField(
        choices=[("", "All Statuses"), *Invoice.PAYMENT_STATUS_CHOICES],
        required=False,
        label="Payment Status",
        widget=forms.Select(attrs={"class": "field-input", "id": "id_status"}),
    )
    customer = forms.ChoiceField(
        choices=[("", "All Customers")],
        required=False,
        label="Customer",
        widget=forms.Select(attrs={"class": "field-input", "id": "id_customer"}),
    )
    category = forms.ChoiceField(
        choices=[("", "All Categories"), *Product.CATEGORY_CHOICES],
        required=False,
        label="Product Category",
        widget=forms.Select(attrs={"class": "field-input", "id": "id_category"}),
    )
    search = forms.CharField(
        required=False,
        max_length=120,
        label="Search Invoice / Customer",
        widget=forms.TextInput(
            attrs={
                "class": "field-input",
                "id": "id_search",
                "placeholder": "Invoice #, Customer, Phone, or Email",
            }
        ),
    )
    report_type = forms.ChoiceField(
        choices=list(REPORT_TYPES.items()),
        required=False,
        initial="sales",
        label="Report Type",
        widget=forms.Select(attrs={"class": "field-input", "id": "id_report_type"}),
    )
    output_format = forms.ChoiceField(
        choices=OUTPUT_FORMAT_CHOICES,
        required=False,
        initial="preview",
        label="Output Format",
        widget=forms.Select(attrs={"class": "field-input", "id": "id_output_format"}),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        customer_choices = [("", "All Customers")] + [
            (str(c.id), f"{c.name} ({c.phone})")
            for c in Customer.objects.order_by("name").only("id", "name", "phone")
        ]
        self.fields["customer"].choices = customer_choices

    def clean(self):
        cleaned_data = super().clean()
        period = (cleaned_data.get("period") or "all").strip()
        start_date = cleaned_data.get("start_date")
        end_date = cleaned_data.get("end_date")

        if (
            period == "custom"
            and not start_date
            and not end_date
            and "start_date" not in self.errors
            and "end_date" not in self.errors
        ):
            self.add_error(
                "start_date",
                "Please select at least a From Date or To Date for a custom date range.",
            )

        if start_date and end_date and start_date > end_date:
            self.add_error(
                "start_date",
                "From Date cannot be later than To Date.",
            )

        return cleaned_data
