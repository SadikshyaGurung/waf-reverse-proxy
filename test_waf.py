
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
