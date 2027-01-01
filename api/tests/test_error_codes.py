from app.core.error_codes import structured_detail


def test_known_detail_gets_a_stable_code():
    payload = structured_detail("Job not found", 404)
    assert payload["code"] == "job_not_found"
    assert payload["message"] == "Job not found"


def test_unknown_404_falls_back_to_not_found():
    payload = structured_detail("Something missing", 404)
    assert payload["code"] == "not_found"
