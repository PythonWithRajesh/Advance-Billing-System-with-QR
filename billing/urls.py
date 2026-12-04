from django.urls import path
from . import views


urlpatterns = [

    # Home / Root
    path(
        "",
        views.home,
        name="home",
    ),

    # Admin
    path(
        "admin-login/",
        views.admin_login,
        name="admin_login"
    ),

    path(
        "admin-register/",
        views.admin_register,
        name="admin_register",
    ),

    path(
        "api/admin/register/",
        views.admin_register_api,
        name="admin_register_api",
    ),

    path(
        "admin-dashboard/",
        views.admin_dashboard,
        name="admin_dashboard"
    ),

    path(
        "admin-reports/",
        views.admin_reports,
        name="admin_reports"
    ),

    path(
        "admin-reports/export/",
        views.admin_reports_export,
        name="admin_reports_export"
    ),

    path(
        "admin-reports/export/pdf/",
        views.admin_reports_pdf,
        name="admin_reports_pdf"
    ),

    # Distributor
    path(
        "distributor-login/",
        views.distributor_login,
        name="distributor_login"
    ),
    path(
        "distributor-register/",
        views.distributor_register,
        name="distributor_register"
    ),

    path(
        "distributor-profile/",
        views.distributor_profile,
        name="distributor_profile"
    ),

    path(
        "distributor-dashboard/",
        views.distributor_dashboard,
        name="distributor_dashboard"
    ),

    # Logout
    path(
        "logout/",
        views.user_logout,
        name="user_logout"
    ),

    # Forgot Password (Web Views)
    path(
        "forgot-password/",
        views.forgot_password,
        name="forgot_password"
    ),

    path(
        "verify-otp/",
        views.verify_otp,
        name="verify_otp"
    ),

    path(
        "resend-otp/",
        views.resend_otp,
        name="resend_otp"
    ),

    path(
        "reset-password/",
        views.reset_password,
        name="reset_password"
    ),

    # Admin Password Recovery (Web Aliases)
    path(
        "admin/forgot-password/",
        views.admin_forgot_password,
        name="admin_forgot_password",
    ),
    path(
        "admin/verify-otp/",
        views.admin_verify_otp,
        name="admin_verify_otp",
    ),
    path(
        "admin/resend-otp/",
        views.admin_resend_otp,
        name="admin_resend_otp",
    ),
    path(
        "admin/reset-password/",
        views.admin_reset_password,
        name="admin_reset_password",
    ),

    # Admin Password Recovery - REST API Endpoints
    path(
        "api/admin/password-reset/request/",
        views.admin_password_reset_request_api,
        name="admin_password_reset_request_api",
    ),
    path(
        "api/admin/password-reset/verify-otp/",
        views.admin_password_reset_verify_api,
        name="admin_password_reset_verify_api",
    ),
    path(
        "api/admin/password-reset/confirm/",
        views.admin_password_reset_confirm_api,
        name="admin_password_reset_confirm_api",
    ),
    path(
        "api/admin/password-reset/resend-otp/",
        views.admin_password_reset_resend_api,
        name="admin_password_reset_resend_api",
    ),
    path(
        "api/admin/forgot-password/",
        views.admin_password_reset_request_api,
    ),
    path(
        "api/admin/verify-otp/",
        views.admin_password_reset_verify_api,
    ),
    path(
        "api/admin/reset-password/",
        views.admin_password_reset_confirm_api,
    ),

    path(
        "add-customer/",
        views.add_customer,
        name="add_customer"
    ),
    path(
        "customer-register/",
        views.add_customer,
        name="customer_register",
    ),

    path(
        "api/distributor/customers/register/",
        views.distributor_customer_register_api,
        name="distributor_customer_register_api",
    ),
    path(
        "api/distributor/register-customer/",
        views.distributor_customer_register_api,
    ),
    path(
        "api/distributor/customers/",
        views.distributor_customer_list_api,
        name="distributor_customer_list_api",
    ),

    path(
        "customers/",
        views.customer_list,
        name="customer_list"
    ),

    path(
        "customers/edit/<int:customer_id>/",
        views.edit_customer,
        name="edit_customer"
    ),

    path(
        "customers/delete/<int:customer_id>/",
        views.delete_customer,
        name="delete_customer"
    ),

    path(
        "add-product/",
        views.add_product,
        name="add_product"
    ),

    path(
        "products/",
        views.product_list,
        name="product_list"
    ),

    path(
        "products/<int:product_id>/",
        views.product_detail,
        name="product_detail",
    ),

    path(
        "products/edit/<int:product_id>/",
        views.edit_product,
        name="edit_product"
    ),

    path(
        "products/delete/<int:product_id>/",
        views.delete_product,
        name="delete_product"
    ),

    # Product CRUD REST APIs
    path(
        "api/products/",
        views.product_collection_api,
        name="product_collection_api",
    ),
    path(
        "api/products/<int:product_id>/",
        views.product_detail_api,
        name="product_detail_api",
    ),

    path(
        "invoices/",
        views.invoice_list,
        name="invoice_list",
    ),
    path(
        "invoices/report/",
        views.invoice_report,
        name="invoice_report",
    ),
    path(
        "invoices/report/pdf/",
        views.invoice_report_pdf,
        name="invoice_report_pdf",
    ),
    path(
        "invoices/create/",
        views.create_invoice,
        name="create_invoice",
    ),
    path(
        "invoices/<int:invoice_id>/",
        views.invoice_detail,
        name="invoice_detail",
    ),
    path(
        "invoices/<int:invoice_id>/pdf/",
        views.invoice_pdf_view,
        name="invoice_pdf",
    ),
    path(
        "invoices/<int:invoice_id>/qr/",
        views.invoice_qr_image,
        name="invoice_qr_image",
    ),
    path(
        "api/qr/decode/",
        views.qr_decode_api,
        name="qr_decode_api",
    ),
    path(
        "api/invoices/qr/decode/",
        views.qr_decode_api,
    ),
]