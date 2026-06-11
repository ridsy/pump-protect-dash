"""Backend tests for ORIENT WATER MART PUMPS API — change request regression."""
import os
import time
import pytest
import requests
from datetime import datetime, timezone

BASE_URL = os.environ.get("EXPO_PUBLIC_BACKEND_URL", "https://pump-protect-dash.preview.emergentagent.com").rstrip("/")
API = f"{BASE_URL}/api"

ADMIN_EMAIL = "admin@orientpumps.com"
ADMIN_PASSWORD = "Admin@123"
DEALER_MOBILE = "9999900001"
DEALER_OTP = "123456"


@pytest.fixture(scope="module")
def admin_token():
    r = requests.post(f"{API}/admin/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}, timeout=20)
    assert r.status_code == 200, f"admin login failed: {r.status_code} {r.text}"
    return r.json()["access_token"]


@pytest.fixture(scope="module")
def dealer_token():
    r = requests.post(f"{API}/dealer/request-otp", json={"mobile": DEALER_MOBILE}, timeout=20)
    assert r.status_code == 200
    r2 = requests.post(f"{API}/dealer/verify-otp", json={"mobile": DEALER_MOBILE, "otp": DEALER_OTP}, timeout=20)
    assert r2.status_code == 200
    return r2.json()["access_token"]


def h(tok):
    return {"Authorization": f"Bearer {tok}"}


# ---- Auth basic ----
class TestAuth:
    def test_admin_login_wrong_password(self):
        r = requests.post(f"{API}/admin/login", json={"email": ADMIN_EMAIL, "password": "wrong"}, timeout=20)
        assert r.status_code == 401

    def test_dealer_invalid_otp(self):
        r = requests.post(f"{API}/dealer/verify-otp", json={"mobile": DEALER_MOBILE, "otp": "000000"}, timeout=20)
        assert r.status_code == 400


# ---- Warranty validation (digits only, optional customer, fixed 12 months) ----
class TestWarrantyValidation:
    def test_reject_non_numeric_serial(self, dealer_token):
        r = requests.post(f"{API}/warranties",
                          json={"serial_number": "P1001", "pump_model": "1 HP / 2 Stage"},
                          headers=h(dealer_token), timeout=20)
        assert r.status_code == 400
        assert "numbers only" in r.json()["detail"].lower()

    def test_accept_without_customer_fields(self, dealer_token):
        serial = f"9{int(time.time())%1000000:06d}"
        r = requests.post(f"{API}/warranties",
                          json={"serial_number": serial, "pump_model": "1 HP / 2 Stage"},
                          headers=h(dealer_token), timeout=20)
        assert r.status_code == 200, r.text
        w = r.json()
        assert w["warranty_months"] == 12
        # warranty_end exactly 360 days from start
        start = datetime.fromisoformat(w["warranty_start"])
        end = datetime.fromisoformat(w["warranty_end"])
        assert (end - start).days == 360

    def test_warranty_months_locked_to_12(self, dealer_token):
        serial = f"8{int(time.time())%1000000:06d}"
        r = requests.post(f"{API}/warranties",
                          json={"serial_number": serial, "pump_model": "1 HP Self Priming",
                                "warranty_months": 36},
                          headers=h(dealer_token), timeout=20)
        assert r.status_code == 200
        assert r.json()["warranty_months"] == 12


# ---- Scenario 1-5 full flow ----
class TestScenarios:
    serial_a = "100001"
    serial_b = "100002"
    replacement_serial = "200001"

    def _cleanup(self, admin_token):
        # Best-effort cleanup not available via API; tests rely on clean DB per problem statement.
        pass

    def test_01_register_100001(self, dealer_token):
        r = requests.post(f"{API}/warranties", json={
            "serial_number": self.serial_a, "pump_model": "1 HP / 2 Stage"
        }, headers=h(dealer_token), timeout=20)
        if r.status_code == 400 and "already" in r.text.lower():
            pytest.skip("100001 already exists from a prior run (DB not wiped)")
        assert r.status_code == 200, r.text
        assert r.json()["serial_number"] == self.serial_a
        assert r.json()["status"] == "active"

    def test_02_register_100002(self, dealer_token):
        r = requests.post(f"{API}/warranties", json={
            "serial_number": self.serial_b, "pump_model": "1 HP Self Priming"
        }, headers=h(dealer_token), timeout=20)
        if r.status_code == 400 and "already" in r.text.lower():
            pytest.skip("100002 already exists")
        assert r.status_code == 200, r.text

    def test_03_dashboard_after_register(self, dealer_token):
        r = requests.get(f"{API}/stats/dashboard", headers=h(dealer_token), timeout=20)
        assert r.status_code == 200
        d = r.json()
        assert d["total_pumps"] >= 2

    def test_04_replace_100001_with_200001(self, dealer_token):
        r = requests.post(f"{API}/replacements", json={
            "original_serial_number": self.serial_a,
            "new_serial_number": self.replacement_serial,
        }, headers=h(dealer_token), timeout=20)
        if r.status_code == 400 and "already been replaced" in r.text.lower():
            pytest.skip("Already replaced from prior run")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["new_warranty"]["status"] == "replacement_unit"
        assert body["new_warranty"]["original_serial"] == self.serial_a
        # Inherited warranty_end
        orig_lookup = requests.get(f"{API}/warranties/lookup", params={"serial": self.serial_a},
                                   headers=h(dealer_token), timeout=20).json()
        assert body["new_warranty"]["warranty_end"] == orig_lookup["warranty_end"]
        assert orig_lookup["status"] == "replaced"
        assert orig_lookup["linked_replacement_serial"] == self.replacement_serial

    def test_05_replacement_optional_reason(self, dealer_token):
        # Already done above without reason — verify in replacements list
        r = requests.get(f"{API}/replacements", headers=h(dealer_token), timeout=20)
        assert r.status_code == 200
        found = [x for x in r.json() if x["replacement_serial_number"] == self.replacement_serial]
        assert found, "Replacement not found"

    def test_06_rereg_100001_blocked(self, dealer_token):
        r = requests.post(f"{API}/warranties", json={
            "serial_number": self.serial_a, "pump_model": "1 HP / 2 Stage"
        }, headers=h(dealer_token), timeout=20)
        assert r.status_code == 400
        assert "already registered" in r.json()["detail"].lower()

    def test_07_duplicate_replacement_serial_blocked(self, dealer_token):
        r = requests.post(f"{API}/replacements", json={
            "original_serial_number": self.serial_b,
            "new_serial_number": self.replacement_serial,
        }, headers=h(dealer_token), timeout=20)
        assert r.status_code == 400
        assert "already exists" in r.json()["detail"].lower()

    def test_08_duplicate_original_replace_blocked(self, dealer_token):
        r = requests.post(f"{API}/replacements", json={
            "original_serial_number": self.serial_a,
            "new_serial_number": "200002",
        }, headers=h(dealer_token), timeout=20)
        assert r.status_code == 400
        assert "already been replaced" in r.json()["detail"].lower()

    def test_09_replacement_non_numeric_serial_rejected(self, dealer_token):
        r = requests.post(f"{API}/replacements", json={
            "original_serial_number": "ABC123", "new_serial_number": "300001",
        }, headers=h(dealer_token), timeout=20)
        assert r.status_code == 400
        assert "numbers only" in r.json()["detail"].lower()


# ---- Lookup endpoint ----
class TestLookup:
    def test_lookup_replaced(self, dealer_token):
        r = requests.get(f"{API}/warranties/lookup", params={"serial": "100001"},
                         headers=h(dealer_token), timeout=20)
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["status"] == "replaced"
        assert d["linked_replacement_serial"] == "200001"
        for k in ["remaining_days", "remaining_months", "remaining_days_only"]:
            assert k in d

    def test_lookup_replacement_unit(self, dealer_token):
        r = requests.get(f"{API}/warranties/lookup", params={"serial": "200001"},
                         headers=h(dealer_token), timeout=20)
        assert r.status_code == 200
        d = r.json()
        assert d["status"] == "replacement_unit"
        assert d["original_serial"] == "100001"
        assert "replacement_info" in d

    def test_lookup_not_found(self, dealer_token):
        r = requests.get(f"{API}/warranties/lookup", params={"serial": "999999999"},
                         headers=h(dealer_token), timeout=20)
        assert r.status_code == 404

    def test_lookup_dealer_scoped(self, dealer_token):
        # Dealer can only see own — 100001 registered by demo dealer should be visible
        r = requests.get(f"{API}/warranties/lookup", params={"serial": "100001"},
                         headers=h(dealer_token), timeout=20)
        assert r.status_code == 200


# ---- Admin reports ----
class TestAdminReports:
    def test_dealer_wise_report(self, admin_token):
        r = requests.get(f"{API}/admin/reports/dealer-wise", headers=h(admin_token), timeout=20)
        assert r.status_code == 200
        items = r.json()
        assert isinstance(items, list)
        demo = next((x for x in items if x["mobile"] == DEALER_MOBILE), None)
        assert demo is not None
        for k in ["warranty_registrations", "replacements", "active_warranties", "expired_warranties"]:
            assert k in demo
        assert demo["warranty_registrations"] >= 2
        assert demo["replacements"] >= 1

    def test_dealer_wise_export_xlsx(self, admin_token):
        r = requests.get(f"{API}/admin/export/dealer-wise", params={"fmt": "xlsx"},
                         headers=h(admin_token), timeout=30)
        assert r.status_code == 200
        assert "spreadsheetml" in r.headers.get("content-type", "")

    def test_dealer_wise_export_csv(self, admin_token):
        r = requests.get(f"{API}/admin/export/dealer-wise", params={"fmt": "csv"},
                         headers=h(admin_token), timeout=30)
        assert r.status_code == 200
        assert "csv" in r.headers.get("content-type", "")

    def test_admin_dealers_counts(self, admin_token):
        r = requests.get(f"{API}/admin/dealers", headers=h(admin_token), timeout=20)
        assert r.status_code == 200
        demo = next((x for x in r.json() if x["mobile"] == DEALER_MOBILE), None)
        assert demo is not None
        # Includes replacement_unit warranty record in total_registrations (3: 100001, 100002, 200001)
        assert demo["total_registrations"] >= 2
        assert demo["total_replacements"] >= 1


# ---- Dashboard ----
class TestDashboard:
    def test_admin_stats(self, admin_token):
        r = requests.get(f"{API}/stats/dashboard", headers=h(admin_token), timeout=20)
        assert r.status_code == 200
        d = r.json()
        for k in ["total_dealers", "total_pumps", "active_warranties",
                  "replaced_pumps", "expired_warranties", "trend"]:
            assert k in d
        assert isinstance(d["trend"], list) and len(d["trend"]) == 6
        assert d["replaced_pumps"] >= 1
