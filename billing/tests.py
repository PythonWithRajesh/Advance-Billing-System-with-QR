import base64
import json
from datetime import timedelta
from decimal import Decimal
from django.test import TestCase, Client
from django.contrib.auth.models import User
from django.utils import timezone
from django.core import mail
from django.urls import reverse

from billing.models import PasswordResetOTP, Customer, DistributorProfile, Product, Invoice, InvoiceItem
from billing.email_service import (
    send_password_recovery_otp_email,
    send_password_reset_success_email,
    get_client_ip,
    mask_email_address,
)
from billing.utils import (
    generate_secure_otp,
    mask_email,
    validate_admin_password_complexity,
    generate_admin_reset_token,
    verify_admin_reset_token,
)


class AdminRegistrationWebTestCase(TestCase):
    """
    Tests for Admin user web registration form (/admin-register/).
    """

    def setUp(self):
        self.client = Client()
        self.register_url = reverse("admin_register")
        self.login_url = reverse("admin_login")
        self.valid_admin_data = {
            "username": "new_admin_user",
            "name": "Jane Administrator",
            "email": "jane.admin@enterprise.com",
            "password": "SecurePassword2026",
            "confirm_password": "SecurePassword2026",
            "ack_superuser": "on",
        }

    def test_registration_page_renders_properly(self):
        response = self.client.get(self.register_url)
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertIn("Create Admin Account", content)
        self.assertIn("System Administrator Registration", content)
        self.assertIn("username", content)
        self.assertIn("email", content)
        self.assertIn("password", content)
        self.assertIn("confirm_password", content)
        self.assertIn("ackSuperuser", content)
        self.assertIn("Password Strength:", content)

    def test_registration_authenticated_admin_redirects_to_dashboard(self):
        admin = User.objects.create_superuser(
            username="logged_in_admin",
            email="logged@test.com",
            password="Password123"
        )
        self.client.force_login(admin)
        response = self.client.get(self.register_url)
        self.assertRedirects(response, reverse("admin_dashboard"))

    def test_registration_validation_empty_fields(self):
        response = self.client.post(self.register_url, {})
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertIn("Username is required.", content)
        self.assertIn("Email address is required.", content)
        self.assertIn("Password is required.", content)

    def test_registration_validation_short_username(self):
        data = self.valid_admin_data.copy()
        data["username"] = "ab"
        response = self.client.post(self.register_url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Username must be at least 3 characters.", response.content.decode("utf-8"))

    def test_registration_validation_weak_passwords(self):
        weak_cases = [
            ("short1A", "Password must be at least 8 characters."),
            ("nouppercase123", "Password must contain at least one uppercase letter."),
            ("NOLOWERCASE123", "Password must contain at least one lowercase letter."),
            ("NoDigitsAtAllHere", "Password must contain at least one number."),
        ]
        for weak_pwd, expected_err in weak_cases:
            data = self.valid_admin_data.copy()
            data["password"] = weak_pwd
            data["confirm_password"] = weak_pwd
            response = self.client.post(self.register_url, data)
            self.assertEqual(response.status_code, 200)
            self.assertIn(expected_err, response.content.decode("utf-8"))

    def test_registration_validation_password_mismatch(self):
        data = self.valid_admin_data.copy()
        data["confirm_password"] = "MismatchPass123"
        response = self.client.post(self.register_url, data)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Passwords do not match.", response.content.decode("utf-8"))

    def test_registration_validation_duplicate_username_and_email(self):
        User.objects.create_user(
            username="existing_admin",
            email="existing@enterprise.com",
            password="Password123"
        )
        data = self.valid_admin_data.copy()
        data["username"] = "existing_admin"
        data["email"] = "existing@enterprise.com"
        response = self.client.post(self.register_url, data)
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertIn("An account with this username already exists.", content)
        self.assertIn("An account with this email already exists.", content)

    def test_registration_success_flow(self):
        response = self.client.post(self.register_url, self.valid_admin_data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertRedirects(response, self.login_url)
        content = response.content.decode("utf-8")
        self.assertIn("registered successfully", content)

        # Check DB user attributes
        created_user = User.objects.get(username="new_admin_user")
        self.assertTrue(created_user.is_staff)
        self.assertTrue(created_user.is_superuser)
        self.assertEqual(created_user.email, "jane.admin@enterprise.com")
        self.assertTrue(created_user.check_password("SecurePassword2026"))

        # Verify newly created admin can log in
        login_res = self.client.post(self.login_url, {
            "username": "new_admin_user",
            "password": "SecurePassword2026",
        }, follow=True)
        self.assertEqual(login_res.status_code, 200)
        self.assertRedirects(login_res, reverse("admin_dashboard"))


class AdminRegistrationAPITestCase(TestCase):
    """
    Tests for Admin user REST API registration (/api/admin/register/).
    """

    def setUp(self):
        self.client = Client()
        self.api_url = reverse("admin_register_api")

    def test_api_method_not_allowed(self):
        response = self.client.get(self.api_url)
        self.assertEqual(response.status_code, 405)
        data = response.json()
        self.assertFalse(data["success"])
        self.assertIn("Method not allowed", data["message"])

    def test_api_empty_payload(self):
        response = self.client.post(
            self.api_url,
            data=json.dumps({}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertFalse(data["success"])
        self.assertIn("username", data["errors"])
        self.assertIn("email", data["errors"])
        self.assertIn("password", data["errors"])

    def test_api_invalid_username_characters(self):
        payload = {
            "username": "invalid username with spaces!",
            "email": "test@enterprise.com",
            "password": "ValidPassword123",
        }
        response = self.client.post(
            self.api_url,
            data=json.dumps(payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("username", response.json()["errors"])

    def test_api_password_complexity(self):
        payload = {
            "username": "api_admin_user",
            "email": "api.admin@enterprise.com",
            "password": "weak",
        }
        response = self.client.post(
            self.api_url,
            data=json.dumps(payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("password", response.json()["errors"])

    def test_api_success_json_payload(self):
        payload = {
            "username": "api_super_admin",
            "email": "api.super@enterprise.com",
            "name": "API Administrator",
            "password": "ApiSuperPassword2026",
            "confirm_password": "ApiSuperPassword2026",
        }
        response = self.client.post(
            self.api_url,
            data=json.dumps(payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["data"]["username"], "api_super_admin")
        self.assertTrue(data["data"]["is_staff"])
        self.assertTrue(data["data"]["is_superuser"])

        # Direct database verification
        user = User.objects.get(username="api_super_admin")
        self.assertTrue(user.is_staff)
        self.assertTrue(user.is_superuser)
        self.assertTrue(user.check_password("ApiSuperPassword2026"))

    def test_api_form_urlencoded_payload(self):
        payload = {
            "username": "form_admin_user",
            "email": "form.admin@enterprise.com",
            "name": "Form Admin",
            "password": "FormPassword2026",
            "confirm_password": "FormPassword2026",
        }
        response = self.client.post(self.api_url, payload)
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertTrue(data["success"])
        user = User.objects.get(username="form_admin_user")
        self.assertTrue(user.is_superuser)


class AdminPasswordRecoveryWebTestCase(TestCase):
    """
    Tests for Admin user password recovery web flow (Forgot Password -> Verify OTP -> Reset Password).
    """

    def setUp(self):
        self.client = Client()
        mail.outbox = []
        self.admin_username = "recovery_admin"
        self.admin_email = "recovery.admin@enterprise.com"
        self.admin_user = User.objects.create_user(
            username=self.admin_username,
            email=self.admin_email,
            password="OldAdminPassword123",
            first_name="Arthur",
            last_name="Pendelton",
        )
        self.admin_user.is_staff = True
        self.admin_user.is_superuser = True
        self.admin_user.save()

        self.regular_user = User.objects.create_user(
            username="distributor_joe",
            email="joe@distributor.com",
            password="JoePassword123",
        )
        self.regular_user.is_staff = False
        self.regular_user.is_superuser = False
        self.regular_user.save()

    def test_forgot_password_page_renders(self):
        response = self.client.get(reverse("forgot_password"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("Forgot Password?", response.content.decode("utf-8"))

    def test_forgot_password_empty_identifier(self):
        response = self.client.post(reverse("forgot_password"), {"username": ""})
        self.assertEqual(response.status_code, 200)
        self.assertIn("Please enter your admin username or email address.", response.content.decode("utf-8"))

    def test_forgot_password_non_existent_user(self):
        response = self.client.post(reverse("forgot_password"), {"username": "ghost_admin_999"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("No account found matching this username or email.", response.content.decode("utf-8"))

    def test_forgot_password_regular_user_access_denied(self):
        response = self.client.post(reverse("forgot_password"), {"username": "distributor_joe"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("Access denied. Only Administrator accounts can recover passwords", response.content.decode("utf-8"))

    def test_forgot_password_valid_admin_username_flow(self):
        response = self.client.post(reverse("forgot_password"), {"username": self.admin_username}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertRedirects(response, reverse("verify_otp"))

        # Verify OTP record created in DB
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")
        self.assertEqual(len(otp_record.otp), 6)
        self.assertTrue(otp_record.is_valid(10))

        # Verify multi-part email sent
        self.assertEqual(len(mail.outbox), 1)
        sent_email = mail.outbox[0]
        self.assertEqual(sent_email.to, [self.admin_email])
        self.assertIn(otp_record.otp, sent_email.body)
        self.assertIn("Arthur Pendelton", sent_email.body)

    def test_forgot_password_valid_admin_email_flow(self):
        response = self.client.post(reverse("forgot_password"), {"username": self.admin_email}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertRedirects(response, reverse("verify_otp"))
        self.assertTrue(PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).exists())

    def test_verify_otp_no_session_redirects(self):
        response = self.client.get(reverse("verify_otp"))
        self.assertRedirects(response, reverse("forgot_password"))

    def test_verify_otp_wrong_code(self):
        # Initiate recovery
        self.client.post(reverse("forgot_password"), {"username": self.admin_username})

        # Submit wrong OTP
        response = self.client.post(reverse("verify_otp"), {"otp": "000000"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("Invalid verification code. Please check and try again.", response.content.decode("utf-8"))

    def test_verify_otp_brute_force_lockout(self):
        # Initiate recovery
        self.client.post(reverse("forgot_password"), {"username": self.admin_username})

        # Submit 6 wrong attempts
        for _ in range(5):
            self.client.post(reverse("verify_otp"), {"otp": "111111"})
        
        response = self.client.post(reverse("verify_otp"), {"otp": "111111"})
        self.assertIn("Maximum verification attempts exceeded.", response.content.decode("utf-8"))

        # Check OTPs were invalidated in DB
        self.assertFalse(PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).exists())

    def test_verify_otp_expired_code(self):
        # Create expired OTP
        self.client.post(reverse("forgot_password"), {"username": self.admin_username})
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")
        otp_record.created_at = timezone.now() - timedelta(minutes=11)
        otp_record.save()

        response = self.client.post(reverse("verify_otp"), {"otp": otp_record.otp})
        self.assertIn("Verification code has expired. Please request a new OTP.", response.content.decode("utf-8"))

    def test_verify_otp_success_flow(self):
        self.client.post(reverse("forgot_password"), {"username": self.admin_username})
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")

        response = self.client.post(reverse("verify_otp"), {"otp": otp_record.otp}, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertRedirects(response, reverse("reset_password"))

        # Verify OTP marked as used
        otp_record.refresh_from_db()
        self.assertTrue(otp_record.is_used)

    def test_resend_otp_rate_limiting_and_regeneration(self):
        self.client.post(reverse("forgot_password"), {"username": self.admin_username})
        
        # Immediate resend (< 30s) triggers cooldown
        response = self.client.get(reverse("resend_otp"), follow=True)
        self.assertIn("Please wait at least 30 seconds", response.content.decode("utf-8"))

        # Manipulate session timestamp to simulate time elapsed
        session = self.client.session
        session["last_otp_sent_at"] = (timezone.now() - timedelta(seconds=35)).isoformat()
        session.save()

        # Resend should now succeed
        response_ok = self.client.get(reverse("resend_otp"), follow=True)
        self.assertEqual(response_ok.status_code, 200)
        self.assertIn("A new verification code has been dispatched.", response_ok.content.decode("utf-8"))

    def test_reset_password_unverified_session_redirects(self):
        response = self.client.get(reverse("reset_password"))
        self.assertRedirects(response, reverse("forgot_password"))

    def test_reset_password_weak_and_mismatch(self):
        # Complete OTP verification to establish verified session
        self.client.post(reverse("forgot_password"), {"username": self.admin_username})
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")
        self.client.post(reverse("verify_otp"), {"otp": otp_record.otp})

        # Mismatch
        res_mismatch = self.client.post(reverse("reset_password"), {
            "password": "Password123!",
            "confirm_password": "DifferentPassword123!",
        })
        self.assertIn("Passwords do not match.", res_mismatch.content.decode("utf-8"))

        # Weak password (under 8 chars)
        res_weak = self.client.post(reverse("reset_password"), {
            "password": "Pass1",
            "confirm_password": "Pass1",
        })
        self.assertIn("Password must contain at least 8 characters.", res_weak.content.decode("utf-8"))

    def test_reset_password_success_flow(self):
        self.client.post(reverse("forgot_password"), {"username": self.admin_username})
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")
        self.client.post(reverse("verify_otp"), {"otp": otp_record.otp})

        mail.outbox = []
        new_pwd = "BrandNewAdminPassword2026"
        response = self.client.post(reverse("reset_password"), {
            "password": new_pwd,
            "confirm_password": new_pwd,
        }, follow=True)

        self.assertEqual(response.status_code, 200)
        self.assertRedirects(response, reverse("admin_login"))
        self.assertIn("Admin password has been reset successfully", response.content.decode("utf-8"))

        # Verify password in DB
        self.admin_user.refresh_from_db()
        self.assertTrue(self.admin_user.check_password(new_pwd))
        self.assertFalse(self.admin_user.check_password("OldAdminPassword123"))

        # Verify confirmation email sent
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Security Alert: Password Changed", mail.outbox[0].subject)

        # Verify newly reset password can log in to admin
        login_res = self.client.post(reverse("admin_login"), {
            "username": self.admin_username,
            "password": new_pwd,
        }, follow=True)
        self.assertEqual(login_res.status_code, 200)
        self.assertRedirects(login_res, reverse("admin_dashboard"))


class AdminPasswordRecoveryAPITestCase(TestCase):
    """
    Tests for Admin user password recovery REST API endpoints.
    """

    def setUp(self):
        self.client = Client()
        mail.outbox = []
        self.admin_user = User.objects.create_user(
            username="api_recovery_admin",
            email="api.recovery@enterprise.com",
            password="CurrentAdminPassword2026",
            first_name="Grace",
            last_name="Hopper",
        )
        self.admin_user.is_staff = True
        self.admin_user.is_superuser = True
        self.admin_user.save()

        self.regular_user = User.objects.create_user(
            username="regular_joe_api",
            email="joe.api@test.com",
            password="RegularPassword123",
        )
        self.regular_user.is_staff = False
        self.regular_user.is_superuser = False
        self.regular_user.save()

    def test_api_request_method_not_allowed(self):
        res = self.client.get(reverse("admin_password_reset_request_api"))
        self.assertEqual(res.status_code, 405)

    def test_api_request_empty_identifier(self):
        res = self.client.post(
            reverse("admin_password_reset_request_api"),
            data=json.dumps({}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertFalse(res.json()["success"])

    def test_api_request_non_admin_forbidden(self):
        res = self.client.post(
            reverse("admin_password_reset_request_api"),
            data=json.dumps({"identifier": "regular_joe_api"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 403)
        self.assertFalse(res.json()["success"])
        self.assertIn("Only Administrator accounts", res.json()["message"])

    def test_api_request_success(self):
        res = self.client.post(
            reverse("admin_password_reset_request_api"),
            data=json.dumps({"identifier": "api_recovery_admin"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["data"]["username"], "api_recovery_admin")
        self.assertIn("@enterprise.com", data["data"]["email_masked"])

        # Check DB
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")
        self.assertEqual(len(otp_record.otp), 6)

        # Check email dispatched
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn(otp_record.otp, mail.outbox[0].body)

    def test_api_verify_otp_wrong_code(self):
        self.client.post(
            reverse("admin_password_reset_request_api"),
            data=json.dumps({"identifier": "api_recovery_admin"}),
            content_type="application/json",
        )
        res = self.client.post(
            reverse("admin_password_reset_verify_api"),
            data=json.dumps({"identifier": "api_recovery_admin", "otp": "000000"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertFalse(res.json()["success"])
        self.assertIn("Invalid or already used", res.json()["message"])

    def test_api_verify_otp_success_returns_signed_token(self):
        self.client.post(
            reverse("admin_password_reset_request_api"),
            data=json.dumps({"identifier": "api_recovery_admin"}),
            content_type="application/json",
        )
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")

        res = self.client.post(
            reverse("admin_password_reset_verify_api"),
            data=json.dumps({"identifier": "api_recovery_admin", "otp": otp_record.otp}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["success"])
        reset_token = data["data"]["reset_token"]
        self.assertTrue(len(reset_token) > 20)

        # Verify token validity directly
        verified_user, err = verify_admin_reset_token(reset_token)
        self.assertEqual(verified_user, self.admin_user)
        self.assertIsNone(err)

    def test_api_confirm_weak_password_rejected(self):
        self.client.post(
            reverse("admin_password_reset_request_api"),
            data=json.dumps({"identifier": "api_recovery_admin"}),
            content_type="application/json",
        )
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")
        verify_res = self.client.post(
            reverse("admin_password_reset_verify_api"),
            data=json.dumps({"identifier": "api_recovery_admin", "otp": otp_record.otp}),
            content_type="application/json",
        )
        token = verify_res.json()["data"]["reset_token"]

        res = self.client.post(
            reverse("admin_password_reset_confirm_api"),
            data=json.dumps({
                "reset_token": token,
                "password": "weak",
                "confirm_password": "weak",
            }),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 400)
        self.assertFalse(res.json()["success"])
        self.assertIn("at least 8 characters", res.json()["message"])

    def test_api_confirm_success_flow(self):
        self.client.post(
            reverse("admin_password_reset_request_api"),
            data=json.dumps({"identifier": "api_recovery_admin"}),
            content_type="application/json",
        )
        otp_record = PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).latest("created_at")
        verify_res = self.client.post(
            reverse("admin_password_reset_verify_api"),
            data=json.dumps({"identifier": "api_recovery_admin", "otp": otp_record.otp}),
            content_type="application/json",
        )
        token = verify_res.json()["data"]["reset_token"]

        mail.outbox = []
        new_password = "ApiFinalResetPass2026"
        res = self.client.post(
            reverse("admin_password_reset_confirm_api"),
            data=json.dumps({
                "reset_token": token,
                "password": new_password,
                "confirm_password": new_password,
            }),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["success"])

        # Check DB updated
        self.admin_user.refresh_from_db()
        self.assertTrue(self.admin_user.check_password(new_password))

        # Check confirmation email
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Security Alert: Password Changed", mail.outbox[0].subject)

    def test_api_resend_otp(self):
        res = self.client.post(
            reverse("admin_password_reset_resend_api"),
            data=json.dumps({"identifier": "api_recovery_admin"}),
            content_type="application/json",
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(res.json()["success"])
        self.assertTrue(PasswordResetOTP.objects.filter(user=self.admin_user, is_used=False).exists())


class OTPEmailSystemTestCase(TestCase):
    """
    Tests for OTP multi-part email rendering and service helpers.
    """

    def setUp(self):
        mail.outbox = []
        self.user = User.objects.create_user(
            username="otp_email_tester",
            email="tester@enterprise.com",
            password="SamplePassword123",
            first_name="Nikola",
            last_name="Tesla",
        )

    def test_otp_email_rendering_and_multipart_content(self):
        otp = "987654"
        success, msg = send_password_recovery_otp_email(
            user=self.user,
            otp=otp,
            expiry_minutes=10,
            ip_address="198.51.100.42",
        )
        self.assertTrue(success)
        self.assertEqual(len(mail.outbox), 1)

        sent = mail.outbox[0]
        self.assertIn("Nikola Tesla", sent.body)
        self.assertIn(otp, sent.body)
        self.assertIn("198.51.100.42", sent.body)

        # Check HTML alternative
        self.assertEqual(len(sent.alternatives), 1)
        html_body, mimetype = sent.alternatives[0]
        self.assertEqual(mimetype, "text/html")
        self.assertIn("Nikola Tesla", html_body)
        for digit in list(otp):
            self.assertIn(f">{digit}</span>", html_body)
        self.assertIn("198.51.100.42", html_body)

    def test_success_notification_email(self):
        success, msg = send_password_reset_success_email(self.user, ip_address="198.51.100.42")
        self.assertTrue(success)
        self.assertEqual(len(mail.outbox), 1)
        sent = mail.outbox[0]
        self.assertIn("Password Successfully Updated", sent.alternatives[0][0])

    def test_user_without_email_handled_gracefully(self):
        no_email_user = User.objects.create_user(username="no_email_user")
        success, msg = send_password_recovery_otp_email(no_email_user, "123456")
        self.assertFalse(success)
        self.assertIn("does not have a registered email", msg)

    def test_mask_email_utility(self):
        self.assertEqual(mask_email_address(""), "")
        self.assertEqual(mask_email_address("a@b.com"), "a*@b.com")
        self.assertEqual(mask_email_address("john@enterprise.com"), "j**n@enterprise.com")


class HomeRoutingTestCase(TestCase):
    """
    Tests for root URL (/) routing and LOGIN_URL fallback behavior.
    """

    def setUp(self):
        self.client = Client()

    def test_root_url_renders_home_for_anonymous_user(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        content = response.content.decode("utf-8")
        self.assertIn("Advance Billing System", content)
        self.assertIn(reverse("admin_login"), content)
        self.assertIn(reverse("admin_register"), content)
        self.assertIn(reverse("distributor_login"), content)
        self.assertIn(reverse("distributor_register"), content)

    def test_root_url_redirects_authenticated_admin(self):
        admin = User.objects.create_superuser(
            username="root_admin",
            email="root_admin@test.com",
            password="Password123",
        )
        self.client.force_login(admin)
        response = self.client.get("/")
        self.assertRedirects(response, reverse("admin_dashboard"))

    def test_root_url_redirects_authenticated_distributor(self):
        distributor = User.objects.create_user(
            username="root_distributor",
            email="root_dist@test.com",
            password="Password123",
        )
        self.client.force_login(distributor)
        response = self.client.get("/")
        self.assertRedirects(response, reverse("distributor_dashboard"))

    def test_login_required_redirects_to_home_without_404(self):
        response = self.client.get(reverse("invoice_list"))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.url.startswith("/?next="))


class DistributorCustomerRegistrationAPITestCase(TestCase):
    """
    Tests for Distributor Customer Registration & List REST APIs.
    """

    def setUp(self):
        self.client = Client()
        self.register_url = reverse("distributor_customer_register_api")
        self.list_url = reverse("distributor_customer_list_api")

        self.distributor_password = "DistributorPassword123"
        self.distributor = User.objects.create_user(
            username="dist@enterprise.com",
            email="dist@enterprise.com",
            password=self.distributor_password,
            first_name="Alex Distributor",
        )
        DistributorProfile.objects.create(user=self.distributor, phone="9876543210")

        self.admin = User.objects.create_superuser(
            username="api_admin_blocker",
            email="admin_blocker@enterprise.com",
            password="AdminPassword123",
        )

        self.valid_payload = {
            "name": "Rajesh Lagdhir",
            "email": "rajesh.customer@example.com",
            "phone": "9876501234",
            "address": "42 Market Road, Sector 7",
            "city": "Ahmedabad",
            "state": "Gujarat",
            "pincode": "380015",
        }

    def _basic_auth_header(self, username, password):
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("utf-8")
        return f"Basic {token}"

    def test_method_not_allowed(self):
        self.client.force_login(self.distributor)
        response = self.client.get(self.register_url)
        self.assertEqual(response.status_code, 405)
        self.assertFalse(response.json()["success"])

    def test_unauthenticated_request_rejected(self):
        response = self.client.post(
            self.register_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 401)
        self.assertFalse(response.json()["success"])
        self.assertIn("Authentication required", response.json()["message"])

    def test_invalid_basic_auth_rejected(self):
        response = self.client.post(
            self.register_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
            HTTP_AUTHORIZATION=self._basic_auth_header("dist@enterprise.com", "WrongPass"),
        )
        self.assertEqual(response.status_code, 401)
        self.assertFalse(response.json()["success"])

    def test_admin_superuser_forbidden(self):
        self.client.force_login(self.admin)
        response = self.client.post(
            self.register_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(response.json()["success"])
        self.assertIn("Only Distributor accounts", response.json()["message"])

    def test_inactive_distributor_forbidden(self):
        self.distributor.is_active = False
        self.distributor.save()
        response = self.client.post(
            self.register_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
            HTTP_AUTHORIZATION=self._basic_auth_header("dist@enterprise.com", self.distributor_password),
        )
        self.assertEqual(response.status_code, 401)

    def test_invalid_json_rejected(self):
        self.client.force_login(self.distributor)
        response = self.client.post(
            self.register_url,
            data="{bad-json",
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["message"], "Invalid JSON payload.")

    def test_empty_payload_returns_all_field_errors(self):
        self.client.force_login(self.distributor)
        response = self.client.post(
            self.register_url,
            data=json.dumps({}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        data = response.json()
        self.assertFalse(data["success"])
        for field in ["name", "email", "phone", "address", "city", "state", "pincode"]:
            self.assertIn(field, data["errors"])

    def test_field_format_validations(self):
        self.client.force_login(self.distributor)
        invalid_payload = {
            "name": "R123",
            "email": "not-an-email",
            "phone": "12345",
            "address": "12",
            "city": "A",
            "state": "G",
            "pincode": "3800",
        }
        response = self.client.post(
            self.register_url,
            data=json.dumps(invalid_payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        errors = response.json()["errors"]
        self.assertEqual(errors["name"], "Name can contain only letters and spaces.")
        self.assertEqual(errors["email"], "Please enter a valid email address.")
        self.assertEqual(errors["phone"], "Phone number must contain exactly 10 digits.")
        self.assertEqual(errors["address"], "Please enter a valid address.")
        self.assertEqual(errors["city"], "Please enter a valid city.")
        self.assertEqual(errors["state"], "Please enter a valid state.")
        self.assertEqual(errors["pincode"], "Pincode must contain exactly 6 digits.")

    def test_register_customer_success_via_session(self):
        self.client.force_login(self.distributor)
        response = self.client.post(
            self.register_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertEqual(data["data"]["name"], "Rajesh Lagdhir")
        self.assertEqual(data["data"]["email"], "rajesh.customer@example.com")
        self.assertEqual(data["data"]["phone"], "9876501234")
        self.assertEqual(data["data"]["pincode"], "380015")
        self.assertEqual(data["data"]["registered_by"], "dist@enterprise.com")

        customer = Customer.objects.get(id=data["data"]["id"])
        self.assertEqual(customer.city, "Ahmedabad")
        self.assertEqual(customer.state, "Gujarat")

    def test_register_customer_success_via_basic_auth(self):
        response = self.client.post(
            self.register_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
            HTTP_AUTHORIZATION=self._basic_auth_header("dist@enterprise.com", self.distributor_password),
        )
        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertTrue(data["success"])
        self.assertTrue(Customer.objects.filter(email="rajesh.customer@example.com").exists())

    def test_register_customer_form_urlencoded_success(self):
        self.client.force_login(self.distributor)
        response = self.client.post(self.register_url, self.valid_payload)
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.json()["success"])

    def test_duplicate_email_and_phone_rejected(self):
        Customer.objects.create(**self.valid_payload)
        self.client.force_login(self.distributor)

        response = self.client.post(
            self.register_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        errors = response.json()["errors"]
        self.assertEqual(errors["email"], "A customer with this email already exists.")
        self.assertEqual(errors["phone"], "A customer with this phone number already exists.")

    def test_list_and_search_customers_api(self):
        Customer.objects.create(**self.valid_payload)
        Customer.objects.create(
            name="Priya Mehta",
            email="priya@example.com",
            phone="9988776655",
            address="18 Ring Road",
            city="Surat",
            state="Gujarat",
            pincode="395002",
        )

        # Unauthenticated blocked
        res_unauth = self.client.get(self.list_url)
        self.assertEqual(res_unauth.status_code, 401)

        # Authenticated distributor lists & searches
        self.client.force_login(self.distributor)
        res_all = self.client.get(self.list_url)
        self.assertEqual(res_all.status_code, 200)
        self.assertEqual(res_all.json()["count"], 2)

        res_search = self.client.get(f"{self.list_url}?search=Surat")
        self.assertEqual(res_search.status_code, 200)
        self.assertEqual(res_search.json()["count"], 1)
        self.assertEqual(res_search.json()["data"][0]["name"], "Priya Mehta")


class CustomerRegistrationFrontendTestCase(TestCase):
    """
    Tests for the redesigned Customer Registration front-end (/add-customer/ & /customer-register/).
    """

    def setUp(self):
        self.client = Client()
        self.add_url = reverse("add_customer")
        self.register_alias_url = reverse("customer_register")

        self.distributor = User.objects.create_user(
            username="frontend_dist@enterprise.com",
            email="frontend_dist@enterprise.com",
            password="DistributorPassword123",
        )
        self.admin = User.objects.create_superuser(
            username="frontend_admin",
            email="frontend_admin@enterprise.com",
            password="AdminPassword123",
        )
        self.valid_form_data = {
            "name": "Neha Patel",
            "email": "neha.patel@example.com",
            "phone": "9825012345",
            "city": "Vadodara",
            "state": "Gujarat",
            "pincode": "390001",
            "address": "101 Alkapuri Society",
        }

    def test_unauthenticated_redirect(self):
        response = self.client.get(self.add_url)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.url.startswith("/?next="))

    def test_frontend_renders_for_distributor_with_api_connected(self):
        self.client.force_login(self.distributor)
        for url in [self.add_url, self.register_alias_url]:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 200)
            html = response.content.decode("utf-8")
            self.assertIn("Customer Registration", html)
            self.assertIn("Live Customer Card Preview", html)
            self.assertIn('data-api-url="/api/distributor/customers/register/"', html)
            self.assertIn('data-use-api="true"', html)
            for field in ["name", "email", "phone", "city", "state", "pincode", "address"]:
                self.assertIn(f'name="{field}"', html)

    def test_frontend_sets_use_api_false_for_superuser(self):
        self.client.force_login(self.admin)
        response = self.client.get(self.add_url)
        self.assertEqual(response.status_code, 200)
        self.assertIn('data-use-api="false"', response.content.decode("utf-8"))

    def test_fallback_post_validation_errors_rendered(self):
        self.client.force_login(self.distributor)
        response = self.client.post(self.add_url, {
            "name": "A",
            "email": "bad-email",
            "phone": "123",
            "city": "",
            "state": "",
            "pincode": "99",
            "address": "no",
        })
        self.assertEqual(response.status_code, 200)
        html = response.content.decode("utf-8")
        self.assertIn("Name must contain at least 2 characters.", html)
        self.assertIn("Please enter a valid email address.", html)
        self.assertIn("Phone number must contain exactly 10 digits.", html)
        self.assertIn("Pincode must contain exactly 6 digits.", html)

    def test_fallback_post_creates_customer_and_redirects(self):
        self.client.force_login(self.distributor)
        response = self.client.post(self.add_url, self.valid_form_data, follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertRedirects(response, self.add_url)
        self.assertIn("Customer &#x27;Neha Patel&#x27; added successfully.", response.content.decode("utf-8"))
        self.assertTrue(Customer.objects.filter(email="neha.patel@example.com", phone="9825012345").exists())


class ProductCRUDWebTestCase(TestCase):
    """
    Tests for Web Product CRUD Operations: Create, Read (List/Detail/Search/Filter), Update, Delete.
    """

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            username="product_mgr@enterprise.com",
            email="product_mgr@enterprise.com",
            password="ProductPassword123",
        )
        self.client.force_login(self.user)
        self.valid_product_data = {
            "name": "Wireless Barcode Scanner",
            "category": "Electronics",
            "price": "2499.50",
            "stock": "25",
            "gst_rate": "18.00",
            "description": "2D QR and barcode wireless scanner with USB receiver.",
        }

    def test_create_product_validation_and_success(self):
        # GET renders upgraded form with live preview, View Products link, and connected API
        res_get = self.client.get(reverse("add_product"))
        self.assertEqual(res_get.status_code, 200)
        get_html = res_get.content.decode("utf-8")
        self.assertIn("Live Pricing &amp; GST Preview", get_html)
        self.assertIn('data-api-url="/api/products/"', get_html)
        self.assertIn(reverse("product_list"), get_html)

        # Empty / invalid input check
        res_bad = self.client.post(reverse("add_product"), {
            "name": "A",
            "category": "InvalidCat",
            "price": "-10",
            "stock": "-2",
            "gst_rate": "150",
        })
        self.assertEqual(res_bad.status_code, 200)
        html = res_bad.content.decode("utf-8")
        self.assertIn("Product name must contain at least 2 characters.", html)
        self.assertIn("Please select a valid category.", html)
        self.assertIn("Price must be greater than 0.", html)
        self.assertIn("Stock cannot be negative.", html)
        self.assertIn("GST rate cannot be greater than 100%.", html)

        # Valid create
        res_ok = self.client.post(reverse("add_product"), self.valid_product_data, follow=True)
        self.assertRedirects(res_ok, reverse("add_product"))
        self.assertIn("added successfully", res_ok.content.decode("utf-8"))

        product = Product.objects.get(name="Wireless Barcode Scanner")
        self.assertEqual(product.price, Decimal("2499.50"))
        self.assertEqual(product.stock, 25)
        self.assertEqual(product.gst_rate, Decimal("18.00"))

    def test_read_product_list_search_category_and_detail(self):
        p1 = Product.objects.create(
            name="Thermal Receipt Printer",
            category="Electronics",
            price=Decimal("4500.00"),
            stock=12,
            gst_rate=Decimal("18.00"),
            description="80mm POS thermal printer",
        )
        Product.objects.create(
            name="A4 Billing Paper",
            category="Stationery",
            price=Decimal("320.00"),
            stock=50,
            gst_rate=Decimal("12.00"),
            description="500 sheets ream",
        )

        # List all
        res_list = self.client.get(reverse("product_list"))
        self.assertEqual(res_list.status_code, 200)
        html = res_list.content.decode("utf-8")
        self.assertIn("Product Management", html)
        self.assertIn("Stock Valuation", html)
        self.assertIn("Quick Stock Update", html)
        self.assertIn("Thermal Receipt Printer", html)
        self.assertIn("A4 Billing Paper", html)

        # Filter by stock status
        low_item = Product.objects.create(
            name="USB Cable",
            category="Electronics",
            price=Decimal("150.00"),
            stock=4,
            gst_rate=Decimal("18.00"),
        )
        out_item = Product.objects.create(
            name="Empty Cartridge",
            category="Stationery",
            price=Decimal("500.00"),
            stock=0,
            gst_rate=Decimal("12.00"),
        )
        res_low = self.client.get(f"{reverse('product_list')}?stock=low_stock")
        self.assertIn("USB Cable", res_low.content.decode("utf-8"))
        self.assertNotIn("A4 Billing Paper", res_low.content.decode("utf-8"))

        res_out = self.client.get(f"{reverse('product_list')}?stock=out_of_stock")
        self.assertIn("Empty Cartridge", res_out.content.decode("utf-8"))
        self.assertNotIn("USB Cable", res_out.content.decode("utf-8"))
        low_item.delete()
        out_item.delete()

        # Filter by category
        res_cat = self.client.get(f"{reverse('product_list')}?category=Stationery")
        self.assertEqual(res_cat.status_code, 200)
        html_cat = res_cat.content.decode("utf-8")
        self.assertIn("A4 Billing Paper", html_cat)
        self.assertNotIn("Thermal Receipt Printer", html_cat)

        # Search query
        res_search = self.client.get(f"{reverse('product_list')}?search=Thermal")
        self.assertEqual(res_search.status_code, 200)
        self.assertIn("Thermal Receipt Printer", res_search.content.decode("utf-8"))
        self.assertNotIn("A4 Billing Paper", res_search.content.decode("utf-8"))

        # Detail view
        res_detail = self.client.get(reverse("product_detail", args=[p1.id]))
        self.assertEqual(res_detail.status_code, 200)
        html_detail = res_detail.content.decode("utf-8")
        self.assertIn("Thermal Receipt Printer", html_detail)
        self.assertIn("Rs. 5310.00", html_detail)  # 4500 + 18% GST (810)

        # Missing product detail redirects cleanly
        res_missing = self.client.get(reverse("product_detail", args=[99999]), follow=True)
        self.assertRedirects(res_missing, reverse("product_list"))
        self.assertIn("Product not found.", res_missing.content.decode("utf-8"))

    def test_update_product_success_and_validation(self):
        product = Product.objects.create(
            name="Old Keyboard",
            category="Electronics",
            price=Decimal("800.00"),
            stock=5,
            gst_rate=Decimal("18.00"),
        )

        # GET edit page renders live preview
        res_get = self.client.get(reverse("edit_product", args=[product.id]))
        self.assertEqual(res_get.status_code, 200)
        self.assertIn("Live Pricing &amp; GST Preview", res_get.content.decode("utf-8"))

        # Invalid update
        res_bad = self.client.post(reverse("edit_product", args=[product.id]), {
            "name": "Old Keyboard",
            "category": "Electronics",
            "price": "abc",
            "stock": "5",
            "gst_rate": "18",
        })
        self.assertEqual(res_bad.status_code, 200)
        self.assertIn("Please enter a valid price.", res_bad.content.decode("utf-8"))

        # Valid update
        res_ok = self.client.post(
            reverse("edit_product", args=[product.id]),
            {
                "name": "Mechanical Keyboard",
                "category": "Electronics",
                "price": "1999.00",
                "stock": "15",
                "gst_rate": "18.00",
                "description": "Updated RGB mechanical keyboard",
            },
            follow=True,
        )
        self.assertRedirects(res_ok, reverse("product_list"))
        self.assertIn("updated successfully", res_ok.content.decode("utf-8"))

        product.refresh_from_db()
        self.assertEqual(product.name, "Mechanical Keyboard")
        self.assertEqual(product.price, Decimal("1999.00"))
        self.assertEqual(product.stock, 15)

    def test_delete_product_and_protected_invoice_guard(self):
        deletable = Product.objects.create(
            name="Disposable Cup",
            category="Food",
            price=Decimal("50.00"),
            stock=100,
            gst_rate=Decimal("5.00"),
        )

        # GET should not delete
        res_get = self.client.get(reverse("delete_product", args=[deletable.id]))
        self.assertRedirects(res_get, reverse("product_list"))
        self.assertTrue(Product.objects.filter(id=deletable.id).exists())

        # POST deletes cleanly
        res_del = self.client.post(reverse("delete_product", args=[deletable.id]), follow=True)
        self.assertRedirects(res_del, reverse("product_list"))
        self.assertIn("deleted successfully", res_del.content.decode("utf-8"))
        self.assertFalse(Product.objects.filter(id=deletable.id).exists())

        # Product referenced in an InvoiceItem triggers ProtectedError guard
        invoiced_product = Product.objects.create(
            name="Invoiced Laptop",
            category="Electronics",
            price=Decimal("50000.00"),
            stock=3,
            gst_rate=Decimal("18.00"),
        )
        customer = Customer.objects.create(
            name="Protect Tester",
            email="protect@example.com",
            phone="9999988888",
            address="10 Main Street",
            city="Pune",
            state="Maharashtra",
            pincode="411001",
        )
        invoice = Invoice.objects.create(invoice_number="INV-TEST-001", customer=customer)
        InvoiceItem.objects.create(
            invoice=invoice,
            product=invoiced_product,
            quantity=1,
            unit_price=Decimal("50000.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("9000.00"),
            total_price=Decimal("59000.00"),
        )

        res_protected = self.client.post(reverse("delete_product", args=[invoiced_product.id]), follow=True)
        self.assertRedirects(res_protected, reverse("product_list"))
        self.assertIn("referenced in existing invoices", res_protected.content.decode("utf-8"))
        self.assertTrue(Product.objects.filter(id=invoiced_product.id).exists())


class ProductCRUDAPITestCase(TestCase):
    """
    Tests for Product CRUD REST API (/api/products/ and /api/products/<id>/).
    """

    def setUp(self):
        self.client = Client()
        self.collection_url = reverse("product_collection_api")
        self.password = "ProductApiPass123"
        self.user = User.objects.create_user(
            username="api_prod_user",
            email="api_prod@enterprise.com",
            password=self.password,
        )
        self.valid_payload = {
            "name": "POS Cash Drawer",
            "category": "Electronics",
            "price": "3200.00",
            "stock": 8,
            "gst_rate": "18.00",
            "description": "Heavy duty 5-bill cash drawer",
        }

    def _basic_auth(self, username, password):
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("utf-8")
        return f"Basic {token}"

    def test_unauthenticated_blocked(self):
        res = self.client.get(self.collection_url)
        self.assertEqual(res.status_code, 401)

    def test_full_api_crud_lifecycle(self):
        auth_header = self._basic_auth("api_prod_user", self.password)

        # 1. CREATE (POST /api/products/)
        res_create = self.client.post(
            self.collection_url,
            data=json.dumps(self.valid_payload),
            content_type="application/json",
            HTTP_AUTHORIZATION=auth_header,
        )
        self.assertEqual(res_create.status_code, 201)
        created = res_create.json()["data"]
        product_id = created["id"]
        self.assertEqual(created["name"], "POS Cash Drawer")
        self.assertEqual(created["price_with_gst"], "3776.00")

        # 2. READ LIST (GET /api/products/?category=Electronics&search=Drawer)
        res_list = self.client.get(
            f"{self.collection_url}?category=Electronics&search=Drawer",
            HTTP_AUTHORIZATION=auth_header,
        )
        self.assertEqual(res_list.status_code, 200)
        self.assertEqual(res_list.json()["count"], 1)

        # 3. READ DETAIL (GET /api/products/<id>/)
        detail_url = reverse("product_detail_api", args=[product_id])
        res_detail = self.client.get(detail_url, HTTP_AUTHORIZATION=auth_header)
        self.assertEqual(res_detail.status_code, 200)
        self.assertEqual(res_detail.json()["data"]["stock"], 8)

        # 4. PARTIAL UPDATE (PATCH /api/products/<id>/)
        res_patch = self.client.patch(
            detail_url,
            data=json.dumps({"stock": 20, "price": "3500.00"}),
            content_type="application/json",
            HTTP_AUTHORIZATION=auth_header,
        )
        self.assertEqual(res_patch.status_code, 200)
        self.assertEqual(res_patch.json()["data"]["stock"], 20)
        self.assertEqual(res_patch.json()["data"]["price"], "3500.00")
        self.assertEqual(res_patch.json()["data"]["name"], "POS Cash Drawer")

        # 5. FULL UPDATE (PUT /api/products/<id>/)
        put_payload = {
            "name": "POS Steel Cash Drawer",
            "category": "Electronics",
            "price": "4000.00",
            "stock": 14,
            "gst_rate": "18.00",
            "description": "Updated steel chassis",
        }
        res_put = self.client.put(
            detail_url,
            data=json.dumps(put_payload),
            content_type="application/json",
            HTTP_AUTHORIZATION=auth_header,
        )
        self.assertEqual(res_put.status_code, 200)
        self.assertEqual(res_put.json()["data"]["name"], "POS Steel Cash Drawer")

        # 6. DELETE (DELETE /api/products/<id>/)
        res_del = self.client.delete(detail_url, HTTP_AUTHORIZATION=auth_header)
        self.assertEqual(res_del.status_code, 200)
        self.assertFalse(Product.objects.filter(id=product_id).exists())

        # 7. READ MISSING -> 404
        res_404 = self.client.get(detail_url, HTTP_AUTHORIZATION=auth_header)
        self.assertEqual(res_404.status_code, 404)

    def test_api_validation_and_protected_delete_conflict(self):
        self.client.force_login(self.user)

        # Validation error on create
        res_bad = self.client.post(
            self.collection_url,
            data=json.dumps({"name": "", "category": "Wrong", "price": "0", "stock": "1.5", "gst_rate": "200"}),
            content_type="application/json",
        )
        self.assertEqual(res_bad.status_code, 400)
        errors = res_bad.json()["errors"]
        for key in ["name", "category", "price", "stock", "gst_rate"]:
            self.assertIn(key, errors)

        # Protected delete -> 409 Conflict
        product = Product.objects.create(
            name="API Invoiced Item",
            category="Other",
            price=Decimal("100.00"),
            stock=10,
            gst_rate=Decimal("5.00"),
        )
        customer = Customer.objects.create(
            name="API Cust",
            email="apicust@example.com",
            phone="9876543211",
            address="123 Park Street",
            city="Mumbai",
            state="Maharashtra",
            pincode="400001",
        )
        invoice = Invoice.objects.create(invoice_number="INV-API-001", customer=customer)
        InvoiceItem.objects.create(
            invoice=invoice,
            product=product,
            quantity=1,
            unit_price=Decimal("100.00"),
            gst_rate=Decimal("5.00"),
            gst_amount=Decimal("5.00"),
            total_price=Decimal("105.00"),
        )

        res_conflict = self.client.delete(reverse("product_detail_api", args=[product.id]))
        self.assertEqual(res_conflict.status_code, 409)
        self.assertIn("referenced in existing invoices", res_conflict.json()["message"])

    def test_api_edge_case_validations_and_methods(self):
        self.client.force_login(self.user)

        # Unsupported method on collection (DELETE -> 405)
        res_405 = self.client.delete(self.collection_url)
        self.assertEqual(res_405.status_code, 405)

        # Invalid category filter on GET -> 400
        res_cat = self.client.get(f"{self.collection_url}?category=NonExistent")
        self.assertEqual(res_cat.status_code, 400)

        # Decimal-string stock ("10.0"), boolean stock, and oversized name (>150 chars)
        res_edge = self.client.post(
            self.collection_url,
            data=json.dumps({
                "name": "X" * 151,
                "category": "Electronics",
                "price": "100.00",
                "stock": "10.0",
                "gst_rate": "18",
            }),
            content_type="application/json",
        )
        self.assertEqual(res_edge.status_code, 400)
        errors = res_edge.json()["errors"]
        self.assertIn("name", errors)
        self.assertIn("stock", errors)

        # Boolean stock string rejected
        res_bool = self.client.post(
            self.collection_url,
            data=json.dumps({
                "name": "Valid Name",
                "category": "Electronics",
                "price": "100.00",
                "stock": True,
                "gst_rate": "18",
            }),
            content_type="application/json",
        )
        self.assertEqual(res_bool.status_code, 400)
        self.assertIn("stock", res_bool.json()["errors"])


class CustomerCRUDWebTestCase(TestCase):
    """
    Tests for Customer Module web CRUD operations, validation, and ProtectedError safeguards.
    """

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            username="cust_mgr@enterprise.com",
            email="cust_mgr@enterprise.com",
            password="CustPassword123",
        )
        self.client.force_login(self.user)
        self.customer = Customer.objects.create(
            name="Kiran Shah",
            email="kiran.shah@example.com",
            phone="9876543210",
            address="15 CG Road, Navrangpura",
            city="Ahmedabad",
            state="Gujarat",
            pincode="380009",
        )

    def test_customer_list_and_search(self):
        Customer.objects.create(
            name="Meera Joshi",
            email="meera@example.com",
            phone="9123456789",
            address="22 Station Road",
            city="Surat",
            state="Gujarat",
            pincode="395003",
        )
        res_all = self.client.get(reverse("customer_list"))
        self.assertEqual(res_all.status_code, 200)
        html = res_all.content.decode("utf-8")
        self.assertIn("Kiran Shah", html)
        self.assertIn("Meera Joshi", html)

        res_search = self.client.get(f"{reverse('customer_list')}?search=Surat")
        self.assertEqual(res_search.status_code, 200)
        self.assertIn("Meera Joshi", res_search.content.decode("utf-8"))
        self.assertNotIn("Kiran Shah", res_search.content.decode("utf-8"))

    def test_add_customer_duplicate_and_max_length_validation(self):
        res_dup = self.client.post(reverse("add_customer"), {
            "name": "K" * 101,
            "email": "kiran.shah@example.com",
            "phone": "9876543210",
            "address": "15 CG Road, Navrangpura",
            "city": "Ahmedabad",
            "state": "Gujarat",
            "pincode": "380009",
        })
        self.assertEqual(res_dup.status_code, 200)
        html = res_dup.content.decode("utf-8")
        self.assertIn("Name cannot exceed 100 characters.", html)
        self.assertIn("A customer with this email already exists.", html)
        self.assertIn("A customer with this phone number already exists.", html)

    def test_edit_customer_validation_and_success(self):
        other = Customer.objects.create(
            name="Other Buyer",
            email="other@example.com",
            phone="9000011111",
            address="99 MG Road",
            city="Rajkot",
            state="Gujarat",
            pincode="360001",
        )
        edit_url = reverse("edit_customer", args=[self.customer.id])

        # GET renders prefilled form
        res_get = self.client.get(edit_url)
        self.assertEqual(res_get.status_code, 200)
        self.assertIn("Kiran Shah", res_get.content.decode("utf-8"))

        # Duplicate email/phone belonging to another customer rejected
        res_dup = self.client.post(edit_url, {
            "name": "Kiran Shah",
            "email": other.email,
            "phone": other.phone,
            "address": "15 CG Road, Navrangpura",
            "city": "Ahmedabad",
            "state": "Gujarat",
            "pincode": "380009",
        })
        self.assertEqual(res_dup.status_code, 200)
        self.assertIn("A customer with this email already exists.", res_dup.content.decode("utf-8"))
        self.assertIn("A customer with this phone number already exists.", res_dup.content.decode("utf-8"))

        # Keeping own email/phone while updating other fields succeeds
        res_ok = self.client.post(edit_url, {
            "name": "Kiran R Shah",
            "email": "kiran.shah@example.com",
            "phone": "9876543210",
            "address": "25 CG Road, Navrangpura",
            "city": "Gandhinagar",
            "state": "Gujarat",
            "pincode": "382010",
        }, follow=True)
        self.assertRedirects(res_ok, reverse("customer_list"))
        self.assertIn("updated successfully", res_ok.content.decode("utf-8"))

        self.customer.refresh_from_db()
        self.assertEqual(self.customer.name, "Kiran R Shah")
        self.assertEqual(self.customer.city, "Gandhinagar")
        self.assertEqual(self.customer.pincode, "382010")

    def test_delete_customer_and_protected_invoice_guard(self):
        deletable = Customer.objects.create(
            name="Temp Buyer",
            email="temp@example.com",
            phone="9777766666",
            address="10 Lake View",
            city="Baroda",
            state="Gujarat",
            pincode="390002",
        )
        # GET doesn't delete
        res_get = self.client.get(reverse("delete_customer", args=[deletable.id]))
        self.assertRedirects(res_get, reverse("customer_list"))
        self.assertTrue(Customer.objects.filter(id=deletable.id).exists())

        # POST deletes cleanly
        res_del = self.client.post(reverse("delete_customer", args=[deletable.id]), follow=True)
        self.assertRedirects(res_del, reverse("customer_list"))
        self.assertIn("deleted successfully", res_del.content.decode("utf-8"))
        self.assertFalse(Customer.objects.filter(id=deletable.id).exists())

        # Customer with invoice triggers ProtectedError guard
        Invoice.objects.create(invoice_number="INV-CUST-PROT-1", customer=self.customer)
        res_prot = self.client.post(reverse("delete_customer", args=[self.customer.id]), follow=True)
        self.assertRedirects(res_prot, reverse("customer_list"))
        self.assertIn("referenced in existing invoices", res_prot.content.decode("utf-8"))
        self.assertTrue(Customer.objects.filter(id=self.customer.id).exists())


class AdminReportsTestCase(TestCase):
    """
    Tests for the dedicated Reports section on Admin Dashboard,
    the full Admin Reports & Analytics hub (/admin-reports/),
    and CSV report exports (/admin-reports/export/).
    """

    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_superuser(
            username="reports_admin",
            email="reports.admin@enterprise.com",
            password="AdminPassword123",
        )
        self.distributor = User.objects.create_user(
            username="reports_dist",
            email="reports.dist@enterprise.com",
            password="DistPassword123",
        )
        self.dashboard_url = reverse("admin_dashboard")
        self.reports_url = reverse("admin_reports")
        self.export_url = reverse("admin_reports_export")

        self.customer_paid = Customer.objects.create(
            name="Apex Retailers",
            email="apex@example.com",
            phone="9876500001",
            address="10 Market Road",
            city="Ahmedabad",
            state="Gujarat",
            pincode="380001",
        )
        self.customer_pending = Customer.objects.create(
            name="=FormulaCustomer",
            email="formula@example.com",
            phone="9876500002",
            address="22 Station Road",
            city="Surat",
            state="Gujarat",
            pincode="395003",
        )

        self.prod_electronics = Product.objects.create(
            name="Smart Barcode Scanner",
            category="Electronics",
            price=Decimal("1000.00"),
            stock=12,
            gst_rate=Decimal("18.00"),
            description="2D QR and barcode scanner",
        )
        self.prod_low_stock = Product.objects.create(
            name="Thermal Paper Roll",
            category="Stationery",
            price=Decimal("200.00"),
            stock=3,
            gst_rate=Decimal("12.00"),
            description="POS receipt paper",
        )
        self.prod_out_of_stock = Product.objects.create(
            name="Bluetooth Mini Printer",
            category="Electronics",
            price=Decimal("2500.00"),
            stock=0,
            gst_rate=Decimal("18.00"),
            description="Portable thermal printer",
        )

        # Paid invoice (today)
        self.inv_paid = Invoice.objects.create(
            invoice_number="INV-RPT-1001",
            customer=self.customer_paid,
            subtotal=Decimal("2000.00"),
            gst_amount=Decimal("360.00"),
            grand_total=Decimal("2360.00"),
            payment_status="Paid",
        )
        InvoiceItem.objects.create(
            invoice=self.inv_paid,
            product=self.prod_electronics,
            quantity=2,
            unit_price=Decimal("1000.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("360.00"),
            total_price=Decimal("2360.00"),
        )

        # Pending invoice (10 days ago)
        self.inv_pending = Invoice.objects.create(
            invoice_number="INV-RPT-1002",
            customer=self.customer_pending,
            subtotal=Decimal("400.00"),
            gst_amount=Decimal("48.00"),
            grand_total=Decimal("448.00"),
            payment_status="Pending",
        )
        InvoiceItem.objects.create(
            invoice=self.inv_pending,
            product=self.prod_low_stock,
            quantity=2,
            unit_price=Decimal("200.00"),
            gst_rate=Decimal("12.00"),
            gst_amount=Decimal("48.00"),
            total_price=Decimal("448.00"),
        )
        ten_days_ago = timezone.now() - timedelta(days=10)
        Invoice.objects.filter(id=self.inv_pending.id).update(invoice_date=ten_days_ago)

        # Cancelled invoice (excluded from active revenue & GST collected)
        self.inv_cancelled = Invoice.objects.create(
            invoice_number="INV-RPT-1003",
            customer=self.customer_paid,
            subtotal=Decimal("2500.00"),
            gst_amount=Decimal("450.00"),
            grand_total=Decimal("2950.00"),
            payment_status="Cancelled",
        )
        InvoiceItem.objects.create(
            invoice=self.inv_cancelled,
            product=self.prod_out_of_stock,
            quantity=1,
            unit_price=Decimal("2500.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("450.00"),
            total_price=Decimal("2950.00"),
        )

    def test_admin_only_access_control(self):
        # Anonymous requests redirect to admin_login
        for url in [self.dashboard_url, self.reports_url, self.export_url]:
            res = self.client.get(url)
            self.assertEqual(res.status_code, 302)
            self.assertIn(reverse("admin_login"), res.url)

        # Distributor (non-superuser) requests are blocked and logged out
        for url in [self.dashboard_url, self.reports_url, self.export_url]:
            self.client.force_login(self.distributor)
            res = self.client.get(url)
            self.assertRedirects(res, reverse("admin_login"))

    def test_admin_dashboard_renders_dedicated_reports_section_and_kpis(self):
        self.client.force_login(self.admin)
        res = self.client.get(self.dashboard_url)
        self.assertEqual(res.status_code, 200)
        content = res.content.decode("utf-8")

        self.assertIn("Reports &amp; Business Analytics", content)
        self.assertIn("Open Full Reports", content)
        self.assertIn("Export Sales CSV", content)
        self.assertIn("Payment Status Breakdown", content)
        self.assertIn("Inventory &amp; Low Stock Alerts", content)
        self.assertIn("Top Selling Products", content)
        self.assertIn("Top Customers", content)

        # Verify KPI totals exclude Cancelled invoice from active billed revenue & GST
        summary = res.context["summary"]
        self.assertEqual(summary["total_invoices"], 3)
        self.assertEqual(summary["active_invoices_count"], 2)
        self.assertEqual(summary["paid_count"], 1)
        self.assertEqual(summary["pending_count"], 1)
        self.assertEqual(summary["cancelled_count"], 1)
        self.assertEqual(summary["billed_revenue"], Decimal("2808.00"))
        self.assertEqual(summary["paid_revenue"], Decimal("2360.00"))
        self.assertEqual(summary["pending_revenue"], Decimal("448.00"))
        self.assertEqual(summary["gst_collected"], Decimal("408.00"))
        self.assertEqual(summary["low_stock_count"], 2)
        self.assertEqual(summary["out_of_stock_count"], 1)

        # Quick period filter on dashboard (Last 7 Days excludes 10-day-old pending invoice)
        res_7d = self.client.get(f"{self.dashboard_url}?period=7d")
        self.assertEqual(res_7d.status_code, 200)
        summary_7d = res_7d.context["summary"]
        self.assertEqual(summary_7d["paid_revenue"], Decimal("2360.00"))
        self.assertEqual(summary_7d["pending_revenue"], Decimal("0.00"))

    def test_admin_reports_hub_tabs_and_filters(self):
        self.client.force_login(self.admin)

        # Overview, Products, Customers, Invoices tabs all render
        for tab in ["overview", "products", "customers", "invoices"]:
            res = self.client.get(f"{self.reports_url}?tab={tab}")
            self.assertEqual(res.status_code, 200)

        # Filter by status=Paid
        res_paid = self.client.get(f"{self.reports_url}?status=Paid&tab=invoices")
        self.assertEqual(res_paid.status_code, 200)
        self.assertEqual(res_paid.context["summary"]["total_invoices"], 1)
        self.assertIn("INV-RPT-1001", res_paid.content.decode("utf-8"))
        self.assertNotIn("INV-RPT-1002", res_paid.content.decode("utf-8"))

        # Filter by category=Stationery
        res_cat = self.client.get(f"{self.reports_url}?category=Stationery&tab=products")
        self.assertEqual(res_cat.status_code, 200)
        content_cat = res_cat.content.decode("utf-8")
        self.assertIn("Thermal Paper Roll", content_cat)
        self.assertNotIn("Smart Barcode Scanner", content_cat)

        # Custom date range including only today
        today_str = timezone.localdate().isoformat()
        res_date = self.client.get(
            f"{self.reports_url}?start_date={today_str}&end_date={today_str}"
        )
        self.assertEqual(res_date.status_code, 200)
        self.assertEqual(res_date.context["summary"]["pending_count"], 0)
        self.assertEqual(res_date.context["summary"]["paid_count"], 1)

        # Invalid date range displays friendly error without crashing
        res_bad = self.client.get(
            f"{self.reports_url}?start_date=2026-12-10&end_date=2026-12-01"
        )
        self.assertEqual(res_bad.status_code, 200)
        self.assertIn("From Date cannot be later than To Date.", res_bad.content.decode("utf-8"))

    def test_admin_reports_csv_exports_and_formula_neutralization(self):
        import csv
        import io

        self.client.force_login(self.admin)

        for rtype, expected_header in [
            ("sales", "Invoice Number"),
            ("gst", "Taxable Subtotal (Rs.)"),
            ("products", "Product Name"),
            ("customers", "Customer Name"),
        ]:
            res = self.client.get(f"{self.export_url}?type={rtype}")
            self.assertEqual(res.status_code, 200)
            self.assertIn("text/csv", res["Content-Type"])
            self.assertIn(f"advance_billing_{rtype}_report_", res["Content-Disposition"])

            rows = list(csv.reader(io.StringIO(res.content.decode("utf-8"))))
            self.assertTrue(len(rows) >= 2)
            self.assertIn(expected_header, rows[0])

        # Verify formula-injection neutralization on customer name '=FormulaCustomer'
        res_cust = self.client.get(f"{self.export_url}?type=customers")
        cust_csv = res_cust.content.decode("utf-8")
        self.assertIn("'=FormulaCustomer", cust_csv)


class InvoiceReportFormTestCase(TestCase):
    """
    Tests for the Invoice Report Generation Form (/invoices/report/),
    date-range filtering, form validation, CSV/PDF generation, and admin PDF export.
    """

    def setUp(self):
        self.client = Client()
        self.report_url = reverse("invoice_report")
        self.admin_pdf_url = reverse("admin_reports_pdf")

        self.admin = User.objects.create_superuser(
            username="inv_rpt_admin",
            email="inv.rpt.admin@enterprise.com",
            password="AdminPassword123",
        )
        self.distributor = User.objects.create_user(
            username="inv_rpt_dist",
            email="inv.rpt.dist@enterprise.com",
            password="DistPassword123",
        )

        self.cust_alpha = Customer.objects.create(
            name="Alpha Traders",
            email="alpha@example.com",
            phone="9876511111",
            address="12 River Road",
            city="Ahmedabad",
            state="Gujarat",
            pincode="380001",
        )
        self.cust_beta = Customer.objects.create(
            name="Beta Enterprises",
            email="beta@example.com",
            phone="9876522222",
            address="45 Ring Road",
            city="Surat",
            state="Gujarat",
            pincode="395002",
        )

        self.product = Product.objects.create(
            name="QR Thermal Printer",
            category="Electronics",
            price=Decimal("3000.00"),
            stock=10,
            gst_rate=Decimal("18.00"),
        )

        # Today's invoice
        self.inv_today = Invoice.objects.create(
            invoice_number="INV-GEN-101",
            customer=self.cust_alpha,
            subtotal=Decimal("3000.00"),
            gst_amount=Decimal("540.00"),
            grand_total=Decimal("3540.00"),
            payment_status="Paid",
        )
        InvoiceItem.objects.create(
            invoice=self.inv_today,
            product=self.product,
            quantity=1,
            unit_price=Decimal("3000.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("540.00"),
            total_price=Decimal("3540.00"),
        )

        # 15 days ago invoice
        self.inv_older = Invoice.objects.create(
            invoice_number="INV-GEN-102",
            customer=self.cust_beta,
            subtotal=Decimal("6000.00"),
            gst_amount=Decimal("1080.00"),
            grand_total=Decimal("7080.00"),
            payment_status="Pending",
        )
        InvoiceItem.objects.create(
            invoice=self.inv_older,
            product=self.product,
            quantity=2,
            unit_price=Decimal("3000.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("1080.00"),
            total_price=Decimal("7080.00"),
        )
        fifteen_days_ago = timezone.now() - timedelta(days=15)
        Invoice.objects.filter(id=self.inv_older.id).update(invoice_date=fifteen_days_ago)

        # Last month invoice
        today = timezone.localdate()
        first_of_this_month = today.replace(day=1)
        last_month_dt = timezone.make_aware(
            timezone.datetime.combine(
                first_of_this_month - timedelta(days=2),
                timezone.datetime.min.time(),
            )
        )
        self.inv_last_month = Invoice.objects.create(
            invoice_number="INV-GEN-103",
            customer=self.cust_alpha,
            subtotal=Decimal("3000.00"),
            gst_amount=Decimal("540.00"),
            grand_total=Decimal("3540.00"),
            payment_status="Paid",
        )
        InvoiceItem.objects.create(
            invoice=self.inv_last_month,
            product=self.product,
            quantity=1,
            unit_price=Decimal("3000.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("540.00"),
            total_price=Decimal("3540.00"),
        )
        Invoice.objects.filter(id=self.inv_last_month.id).update(invoice_date=last_month_dt)

    def test_form_validation_rules(self):
        from billing.forms import InvoiceReportFilterForm

        # Valid date range
        form_ok = InvoiceReportFilterForm(
            data={
                "period": "custom",
                "start_date": "2026-12-01",
                "end_date": "2026-12-03",
                "status": "Paid",
                "customer": str(self.cust_alpha.id),
                "report_type": "sales",
                "output_format": "preview",
            }
        )
        self.assertTrue(form_ok.is_valid())

        # Reversed date range rejected
        form_rev = InvoiceReportFilterForm(
            data={"period": "custom", "start_date": "2026-12-10", "end_date": "2026-12-01"}
        )
        self.assertFalse(form_rev.is_valid())
        self.assertIn("From Date cannot be later than To Date.", form_rev.errors["start_date"])

        # Custom period with empty dates rejected
        form_empty_custom = InvoiceReportFilterForm(data={"period": "custom"})
        self.assertFalse(form_empty_custom.is_valid())
        self.assertIn(
            "Please select at least a From Date or To Date for a custom date range.",
            form_empty_custom.errors["start_date"],
        )

    def test_access_control_for_invoice_report_and_admin_pdf(self):
        # Anonymous user redirected
        res_anon = self.client.get(self.report_url)
        self.assertEqual(res_anon.status_code, 302)
        self.assertTrue(res_anon.url.startswith("/?next="))

        # Distributor can access invoice_report
        self.client.force_login(self.distributor)
        res_dist = self.client.get(self.report_url)
        self.assertEqual(res_dist.status_code, 200)
        self.assertIn("Invoice Report Generation Form", res_dist.content.decode("utf-8"))

        # Distributor cannot access admin_reports_pdf
        res_admin_pdf_blocked = self.client.get(self.admin_pdf_url)
        self.assertRedirects(res_admin_pdf_blocked, reverse("admin_login"))

    def test_date_range_customer_and_last_month_filtering(self):
        self.client.force_login(self.distributor)

        # Custom range for today only -> only INV-GEN-101
        today_str = timezone.localdate().isoformat()
        res_today = self.client.get(
            f"{self.report_url}?period=custom&start_date={today_str}&end_date={today_str}&output_format=preview"
        )
        self.assertEqual(res_today.status_code, 200)
        html_today = res_today.content.decode("utf-8")
        self.assertIn("INV-GEN-101", html_today)
        self.assertNotIn("INV-GEN-102", html_today)
        self.assertEqual(res_today.context["summary"]["total_invoices"], 1)

        # Filter by last_month -> includes INV-GEN-103 and excludes INV-GEN-101
        res_last_month = self.client.get(f"{self.report_url}?period=last_month")
        self.assertEqual(res_last_month.status_code, 200)
        html_lm = res_last_month.content.decode("utf-8")
        self.assertIn("INV-GEN-103", html_lm)
        self.assertNotIn("INV-GEN-101", html_lm)

        # Filter by customer=cust_beta -> only INV-GEN-102
        res_cust = self.client.get(f"{self.report_url}?customer={self.cust_beta.id}")
        self.assertEqual(res_cust.status_code, 200)
        html_cust = res_cust.content.decode("utf-8")
        self.assertIn("INV-GEN-102", html_cust)
        self.assertNotIn("INV-GEN-101", html_cust)

        # Reversed date range with output_format=pdf stays on page with error
        res_bad = self.client.get(
            f"{self.report_url}?period=custom&start_date=2026-12-10&end_date=2026-12-01&output_format=pdf"
        )
        self.assertEqual(res_bad.status_code, 200)
        self.assertIn("From Date cannot be later than To Date.", res_bad.content.decode("utf-8"))

    def test_csv_and_pdf_generation_from_report_form(self):
        self.client.force_login(self.distributor)
        today_str = timezone.localdate().isoformat()

        # Filtered CSV export
        res_csv = self.client.get(
            f"{self.report_url}?period=custom&start_date={today_str}&end_date={today_str}&report_type=sales&output_format=csv"
        )
        self.assertEqual(res_csv.status_code, 200)
        self.assertIn("text/csv", res_csv["Content-Type"])
        csv_body = res_csv.content.decode("utf-8")
        self.assertIn("INV-GEN-101", csv_body)
        self.assertNotIn("INV-GEN-102", csv_body)

        # Filtered PDF export
        res_pdf = self.client.get(
            f"{self.report_url}?period=custom&start_date={today_str}&end_date={today_str}&report_type=sales&output_format=pdf"
        )
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf["Content-Type"], "application/pdf")
        self.assertTrue(res_pdf.content.startswith(b"%PDF"))

        # Admin PDF export across report types
        self.client.force_login(self.admin)
        for rtype in ["sales", "gst", "products", "customers"]:
            res_admin_pdf = self.client.get(f"{self.admin_pdf_url}?type={rtype}")
            self.assertEqual(res_admin_pdf.status_code, 200)
            self.assertEqual(res_admin_pdf["Content-Type"], "application/pdf")
            self.assertTrue(res_admin_pdf.content.startswith(b"%PDF"))

        # Admin dashboard renders the date-range report generation form
        res_dash = self.client.get(reverse("admin_dashboard"))
        self.assertEqual(res_dash.status_code, 200)
        dash_html = res_dash.content.decode("utf-8")
        self.assertIn('aria-label="Filter Invoices by Date Range"', dash_html)
        self.assertIn("Generate Report", dash_html)

    def test_total_invoices_and_amount_collected_within_selected_range(self):
        self.client.force_login(self.admin)

        # Add a second Electronics item to today's paid invoice to verify no double-counting
        second_electronics = Product.objects.create(
            name="USB Barcode Reader",
            category="Electronics",
            price=Decimal("1000.00"),
            stock=5,
            gst_rate=Decimal("18.00"),
        )
        InvoiceItem.objects.create(
            invoice=self.inv_today,
            product=second_electronics,
            quantity=1,
            unit_price=Decimal("1000.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("180.00"),
            total_price=Decimal("1180.00"),
        )

        # All-time range: 3 invoices total (2 Paid totaling 7080.00, 1 Pending 7080.00)
        res_all = self.client.get(self.report_url)
        self.assertEqual(res_all.status_code, 200)
        html_all = res_all.content.decode("utf-8")
        self.assertIn("Total Invoices", html_all)
        self.assertIn("Amount Collected", html_all)
        self.assertIn('<span class="kpi-value" id="kpiTotalInvoices">3</span>', html_all)
        self.assertIn('<span class="kpi-value" id="kpiAmountCollected">₹7080.00</span>', html_all)
        self.assertEqual(res_all.context["summary"]["total_invoices"], 3)
        self.assertEqual(res_all.context["summary"]["amount_collected"], Decimal("7080.00"))

        # Custom range including only today + category=Electronics: 1 invoice, Rs. 3540.00 collected (no duplicate count)
        today_str = timezone.localdate().isoformat()
        res_today_cat = self.client.get(
            f"{self.report_url}?period=custom&start_date={today_str}&end_date={today_str}&category=Electronics"
        )
        self.assertEqual(res_today_cat.status_code, 200)
        html_today = res_today_cat.content.decode("utf-8")
        self.assertIn('<span class="kpi-value" id="kpiTotalInvoices">1</span>', html_today)
        self.assertIn('<span class="kpi-value" id="kpiAmountCollected">₹3540.00</span>', html_today)

        # Range covering 15 days ago only (Pending invoice -> 1 invoice, Rs. 0.00 collected)
        fifteen_days_str = (timezone.localdate() - timedelta(days=15)).isoformat()
        res_pending_range = self.client.get(
            f"{self.report_url}?period=custom&start_date={fifteen_days_str}&end_date={fifteen_days_str}"
        )
        self.assertEqual(res_pending_range.status_code, 200)
        html_pending = res_pending_range.content.decode("utf-8")
        self.assertIn('<span class="kpi-value" id="kpiTotalInvoices">1</span>', html_pending)
        self.assertIn('<span class="kpi-value" id="kpiAmountCollected">₹0.00</span>', html_pending)

        # Admin Reports view also displays Total Invoices and Amount Collected for selected range
        res_admin_rpt = self.client.get(
            f"{reverse('admin_reports')}?period=custom&start_date={today_str}&end_date={today_str}"
        )
        self.assertEqual(res_admin_rpt.status_code, 200)
        admin_rpt_html = res_admin_rpt.content.decode("utf-8")
        self.assertIn("Total Invoices", admin_rpt_html)
        self.assertIn("Amount Collected (Paid)", admin_rpt_html)
        self.assertIn("₹3540.00", admin_rpt_html)

    def test_dedicated_invoice_report_pdf_download_with_xhtml2pdf(self):
        import io
        from pypdf import PdfReader

        pdf_url = reverse("invoice_report_pdf")
        today_str = timezone.localdate().isoformat()

        # Anonymous user redirected
        res_anon = self.client.get(pdf_url)
        self.assertEqual(res_anon.status_code, 302)

        # Distributor downloads filtered PDF via dedicated /invoices/report/pdf/ endpoint
        self.client.force_login(self.distributor)
        res_pdf = self.client.get(
            f"{pdf_url}?period=custom&start_date={today_str}&end_date={today_str}&type=sales&download=1"
        )
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf["Content-Type"], "application/pdf")
        self.assertIn("attachment;", res_pdf["Content-Disposition"])
        self.assertIn("advance_billing_sales_report_", res_pdf["Content-Disposition"])
        self.assertTrue(res_pdf.content.startswith(b"%PDF"))

        # Parse generated PDF bytes to verify xhtml2pdf output contains filtered invoice and totals
        reader = PdfReader(io.BytesIO(res_pdf.content))
        pdf_text = "\n".join(page.extract_text() or "" for page in reader.pages)
        self.assertIn("ADVANCE BILLING SYSTEM", pdf_text)
        self.assertIn("INV-GEN-101", pdf_text)
        self.assertNotIn("INV-GEN-102", pdf_text)
        self.assertIn("Rs. 3540.00", pdf_text)

        # Invalid date range redirects with friendly error instead of broken download
        res_invalid = self.client.get(
            f"{pdf_url}?start_date=2026-12-10&end_date=2026-12-01",
            follow=True,
        )
        self.assertRedirects(res_invalid, self.report_url)
        self.assertIn("From Date cannot be later than To Date.", res_invalid.content.decode("utf-8"))

        # Admin PDF endpoint also validates invalid date range cleanly
        self.client.force_login(self.admin)
        res_admin_invalid = self.client.get(
            f"{self.admin_pdf_url}?start_date=2026-12-10&end_date=2026-12-01",
            follow=True,
        )
        self.assertRedirects(res_admin_invalid, reverse("admin_reports"))
        self.assertIn("From Date cannot be later than To Date.", res_admin_invalid.content.decode("utf-8"))

    def test_empty_date_selection_and_invalid_range_validation(self):
        from billing.forms import InvoiceReportFilterForm
        from billing.reports import build_admin_report_data, parse_report_filters

        # Form validation: empty custom dates still flagged even if another field is invalid
        form_empty_with_bad_status = InvoiceReportFilterForm(
            data={"period": "custom", "status": "UnknownStatus"}
        )
        self.assertFalse(form_empty_with_bad_status.is_valid())
        self.assertIn(
            "Please select at least a From Date or To Date for a custom date range.",
            form_empty_with_bad_status.errors["start_date"],
        )

        # Form validation: invalid calendar date / format rejected
        form_bad_fmt = InvoiceReportFilterForm(
            data={"period": "custom", "start_date": "2026-02-30", "end_date": "12-01-2026"}
        )
        self.assertFalse(form_bad_fmt.is_valid())
        self.assertIn("Invalid From Date format. Use YYYY-MM-DD.", form_bad_fmt.errors["start_date"])
        self.assertIn("Invalid To Date format. Use YYYY-MM-DD.", form_bad_fmt.errors["end_date"])

        # Report parser & dataset: invalid/empty dates set has_date_error and return zero rows
        empty_filters = parse_report_filters({"period": "custom"})
        self.assertTrue(empty_filters["has_date_error"])
        self.assertEqual(empty_filters["date_range_label"], "Invalid Date Range")
        empty_data = build_admin_report_data({"period": "custom"})
        self.assertEqual(empty_data["summary"]["total_invoices"], 0)

        bad_date_data = build_admin_report_data({"start_date": "2026-02-30", "end_date": "2026-12-01"})
        self.assertTrue(bad_date_data["filters"]["has_date_error"])
        self.assertEqual(bad_date_data["summary"]["total_invoices"], 0)
        self.assertIn("Invalid From Date format. Use YYYY-MM-DD.", bad_date_data["filters"]["filter_errors"])

        bad_preset = parse_report_filters({"period": "next_century"})
        self.assertTrue(bad_preset["has_date_error"])
        self.assertIn("Invalid date range preset 'next_century'.", bad_preset["filter_errors"])

        # Distributor report view blocks CSV/PDF downloads on empty custom range
        self.client.force_login(self.distributor)
        for fmt in ["preview", "csv", "pdf"]:
            res_empty = self.client.get(f"{self.report_url}?period=custom&output_format={fmt}")
            self.assertEqual(res_empty.status_code, 200)
            self.assertIn("text/html", res_empty["Content-Type"])
            self.assertIn(
                "Please select at least a From Date or To Date for a custom date range.",
                res_empty.content.decode("utf-8"),
            )
            self.assertEqual(res_empty.context["summary"]["total_invoices"], 0)

        # Dedicated invoice report PDF endpoint rejects empty custom range and invalid format
        pdf_url = reverse("invoice_report_pdf")
        res_pdf_empty = self.client.get(f"{pdf_url}?period=custom", follow=True)
        self.assertRedirects(res_pdf_empty, self.report_url)
        self.assertIn(
            "Please select at least a From Date or To Date for a custom date range.",
            res_pdf_empty.content.decode("utf-8"),
        )

        # Admin reports & export endpoints enforce empty/invalid date range validation
        self.client.force_login(self.admin)
        admin_reports_url = reverse("admin_reports")
        admin_export_url = reverse("admin_reports_export")

        res_admin_empty = self.client.get(f"{admin_reports_url}?period=custom&output_format=csv")
        self.assertEqual(res_admin_empty.status_code, 200)
        self.assertIn("text/html", res_admin_empty["Content-Type"])
        self.assertIn(
            "Please select at least a From Date or To Date for a custom date range.",
            res_admin_empty.content.decode("utf-8"),
        )

        res_export_bad = self.client.get(
            f"{admin_export_url}?start_date=2026-12-10&end_date=2026-12-01",
            follow=True,
        )
        self.assertRedirects(res_export_bad, admin_reports_url)
        self.assertIn("From Date cannot be later than To Date.", res_export_bad.content.decode("utf-8"))

        res_pdf_admin_empty = self.client.get(f"{self.admin_pdf_url}?period=custom", follow=True)
        self.assertRedirects(res_pdf_admin_empty, admin_reports_url)
        self.assertIn(
            "Please select at least a From Date or To Date for a custom date range.",
            res_pdf_admin_empty.content.decode("utf-8"),
        )

        # Admin dashboard form includes custom period marker & client-side validation banner
        res_dash = self.client.get(reverse("admin_dashboard"))
        dash_html = res_dash.content.decode("utf-8")
        self.assertIn('id="dashboardReportForm"', dash_html)
        self.assertIn('id="dashboardDateValidationError"', dash_html)
        self.assertIn('<input type="hidden" name="period" value="custom">', dash_html)


class QRCodeDecoderAPITestCase(TestCase):
    """Tests for the QR code decoder API endpoint (/api/qr/decode/)."""

    def setUp(self):
        self.client = Client()
        self.decode_url = reverse("qr_decode_api")
        self.admin = User.objects.create_superuser(
            username="qr_admin",
            email="qr.admin@enterprise.com",
            password="AdminPassword123",
        )
        self.distributor = User.objects.create_user(
            username="qr_dist",
            email="qr.dist@enterprise.com",
            password="DistPassword123",
        )
        self.customer = Customer.objects.create(
            name="QR Test Customer",
            email="qr.cust@example.com",
            phone="9876543210",
            address="100 QR Street",
            city="Mumbai",
            state="Maharashtra",
            pincode="400001",
        )
        self.product = Product.objects.create(
            name="QR Scanner Pro",
            category="Electronics",
            price=Decimal("1500.00"),
            stock=10,
            gst_rate=Decimal("18.00"),
        )
        self.invoice = Invoice.objects.create(
            invoice_number="INV-QR-DEC-001",
            customer=self.customer,
            subtotal=Decimal("1500.00"),
            gst_amount=Decimal("270.00"),
            grand_total=Decimal("1770.00"),
            payment_status="Paid",
        )
        InvoiceItem.objects.create(
            invoice=self.invoice,
            product=self.product,
            quantity=1,
            unit_price=Decimal("1500.00"),
            gst_rate=Decimal("18.00"),
            gst_amount=Decimal("270.00"),
            total_price=Decimal("1770.00"),
        )

    def _make_qr_uploaded_file(self, payload, fmt="PNG", filename="qr.png", transparent=False):
        import io
        import qrcode
        from django.core.files.uploadedfile import SimpleUploadedFile

        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=6,
            border=2,
        )
        qr.add_data(payload)
        qr.make(fit=True)
        img = qr.make_image(fill_color="#0f172a", back_color="#ffffff").convert("RGBA" if transparent else "RGB")
        if transparent:
            pixels = img.getdata()
            img.putdata([
                (255, 255, 255, 0) if (r, g, b) == (255, 255, 255) else (r, g, b, 255)
                for (r, g, b, a) in pixels
            ])
        buf = io.BytesIO()
        img.save(buf, format=fmt)
        content_type = f"image/{fmt.lower()}"
        return SimpleUploadedFile(filename, buf.getvalue(), content_type=content_type)

    def test_method_not_allowed_and_authentication_required(self):
        res_get = self.client.get(self.decode_url)
        self.assertEqual(res_get.status_code, 405)
        self.assertFalse(res_get.json()["success"])

        res_anon = self.client.post(self.decode_url)
        self.assertEqual(res_anon.status_code, 401)
        self.assertFalse(res_anon.json()["success"])

    def test_upload_validation_errors(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        import io
        from PIL import Image

        self.client.force_login(self.distributor)

        # Missing image file
        res_missing = self.client.post(self.decode_url)
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("No image file uploaded", res_missing.json()["message"])

        # Empty 0-byte file
        empty_file = SimpleUploadedFile("empty.png", b"", content_type="image/png")
        res_empty = self.client.post(self.decode_url, {"image": empty_file})
        self.assertEqual(res_empty.status_code, 400)
        self.assertIn("empty", res_empty.json()["message"].lower())

        # Corrupted / non-image file
        bad_file = SimpleUploadedFile("bad.png", b"not-an-image-payload", content_type="image/png")
        res_bad = self.client.post(self.decode_url, {"image": bad_file})
        self.assertEqual(res_bad.status_code, 400)
        self.assertIn("Invalid or corrupted", res_bad.json()["message"])

        # Valid PNG image without any QR code -> 422
        blank_buf = io.BytesIO()
        Image.new("RGB", (120, 120), color=(255, 255, 255)).save(blank_buf, format="PNG")
        blank_file = SimpleUploadedFile("blank.png", blank_buf.getvalue(), content_type="image/png")
        res_blank = self.client.post(self.decode_url, {"image": blank_file})
        self.assertEqual(res_blank.status_code, 422)
        self.assertIn("No QR code detected", res_blank.json()["message"])

    def test_decode_generic_qr_jpeg_and_transparent_png(self):
        self.client.force_login(self.distributor)

        # Generic QR in JPEG format
        jpeg_qr = self._make_qr_uploaded_file(
            "https://example.com/verify/999", fmt="JPEG", filename="verify.jpg"
        )
        res_jpeg = self.client.post(self.decode_url, {"image": jpeg_qr})
        self.assertEqual(res_jpeg.status_code, 200)
        body_jpeg = res_jpeg.json()
        self.assertTrue(body_jpeg["success"])
        self.assertEqual(body_jpeg["decoded_text"], "https://example.com/verify/999")
        self.assertEqual(body_jpeg["format"], "QRCode")
        self.assertIsNone(body_jpeg["invoice"])

        # Transparent RGBA PNG uploaded under 'file' field to alias route
        rgba_qr = self._make_qr_uploaded_file(
            "TRANSPARENT-QR-PAYLOAD", fmt="PNG", filename="rgba.png", transparent=True
        )
        res_rgba = self.client.post("/api/invoices/qr/decode/", {"file": rgba_qr})
        self.assertEqual(res_rgba.status_code, 200)
        self.assertEqual(res_rgba.json()["decoded_text"], "TRANSPARENT-QR-PAYLOAD")

    def test_decode_invoice_qr_image_with_basic_auth_and_invoice_lookup(self):
        import base64
        from django.core.files.uploadedfile import SimpleUploadedFile
        from billing.utils import generate_invoice_qr_bytes

        qr_bytes = generate_invoice_qr_bytes(self.invoice)
        qr_file = SimpleUploadedFile("invoice_qr.png", qr_bytes, content_type="image/png")

        creds = base64.b64encode(b"qr_admin:AdminPassword123").decode("utf-8")
        res = self.client.post(
            self.decode_url,
            {"image": qr_file},
            HTTP_AUTHORIZATION=f"Basic {creds}",
        )
        self.assertEqual(res.status_code, 200)
        payload = res.json()
        self.assertTrue(payload["success"])
        self.assertEqual(payload["decoded_text"], self.invoice.get_qr_data())
        self.assertIsNotNone(payload["invoice"])
        self.assertTrue(payload["invoice"]["found"])
        self.assertEqual(payload["invoice"]["id"], self.invoice.id)
        self.assertEqual(payload["invoice"]["invoice_number"], "INV-QR-DEC-001")
        self.assertEqual(payload["invoice"]["grand_total"], "1770.00")
        self.assertEqual(payload["invoice"]["payment_status"], "Paid")
        self.assertEqual(
            payload["invoice"]["detail_url"],
            reverse("invoice_detail", args=[self.invoice.id]),
        )
