
import unittest
from unittest.mock import patch, Mock

from waf_proxy import app


class WAFTests(unittest.TestCase):

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    @patch("waf_proxy.requests.request")
    def test_normal_get_request(self, mock_request):
        mock_response = Mock()
        mock_response.content = b"Welcome John"
        mock_response.status_code = 200
        mock_response.headers = {
            "Content-Type": "text/plain"
        }
        mock_request.return_value = mock_response

        response = self.client.get("/?name=John")

        self.assertEqual(response.status_code, 200)
        mock_request.assert_called_once()

    def test_sqli_detection(self):
        response = self.client.get(
            "/?name=admin%27%20OR%201%3D1--"
        )

        self.assertEqual(response.status_code, 403)

    def test_xss_detection(self):
        response = self.client.get(
            "/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
        )

        self.assertEqual(response.status_code, 403)

    def test_double_encoded_xss(self):
        response = self.client.get(
            "/?name=%253Cscript%253Ealert(1)%253C%252Fscript%253E"
        )

        self.assertEqual(response.status_code, 403)

    def test_normal_input_allowed(self):
        with patch("waf_proxy.requests.request") as mock_request:
            mock_response = Mock()
            mock_response.content = b"Welcome John"
            mock_response.status_code = 200
            mock_response.headers = {
                "Content-Type": "text/plain"
            }
            mock_request.return_value = mock_response

            response = self.client.get(
                "/?name=John%20Smith"
            )

            self.assertEqual(response.status_code, 200)
    
    def test_json_body_xss_detection(self):
        response = self.client.patch(
            "/profile/1",
            json={"name": "<script>alert(1)</script>"}
        )
        self.assertEqual(response.status_code, 403)

    def test_url_encoded_form_xss_detection(self):
        response = self.client.post(
            "/login",
            data={"username": "<script>alert(1)</script>"}
        )
        self.assertEqual(response.status_code, 403)

    @patch("waf_proxy.requests.request")
    def test_json_plus_character_preserved(self, mock_request):
        mock_response = Mock()
        mock_response.content = b"OK"
        mock_response.status_code = 200
        mock_response.headers = {"Content-Type": "text/plain"}
        mock_request.return_value = mock_response

        response = self.client.patch(
            "/profile/1",
            json={"value": "C++"},
        )

        self.assertEqual(response.status_code, 200)

        forwarded_body = mock_request.call_args.kwargs["data"]
        self.assertIn(b"C++", forwarded_body)

    def test_repeated_form_parameter_xss_detection(self):
        response = self.client.post(
            "/login",
            data="username=John&username=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            content_type="application/x-www-form-urlencoded"
        )

        self.assertEqual(response.status_code, 403)

    @patch("waf_proxy.requests.request")
    def test_repeated_legitimate_form_parameters_allowed(self, mock_request):
        mock_response = Mock()
        mock_response.content = b"Request received"
        mock_response.status_code = 200
        mock_response.headers = {
            "Content-Type": "text/plain"
        }
        mock_request.return_value = mock_response

        response = self.client.post(
            "/login",
            data="username=John&username=David",
            content_type="application/x-www-form-urlencoded"
        )

        self.assertEqual(response.status_code, 200)
        mock_request.assert_called_once()

    @patch("waf_proxy.requests.request")
    def test_normal_and_keyword_allowed(self, mock_request):
        mock_response = Mock()
        mock_response.content = b"Welcome"
        mock_response.status_code = 200
        mock_response.headers = {
            "Content-Type": "text/plain"
        }
        mock_request.return_value = mock_response

        response = self.client.get(
            "/?name=Tea%20and%20coffee"
        )

        self.assertEqual(response.status_code, 200)

    def test_boolean_sqli_detection(self):
        response = self.client.get(
            "/?name=admin%20OR%201%3D1"
        )

        self.assertEqual(response.status_code, 403)

if __name__ == "__main__":
    unittest.main(verbosity=2)
