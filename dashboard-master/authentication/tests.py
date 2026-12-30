from django.test import TestCase


class LoginRedirectTest(TestCase):
    def test_protected_page_redirects_to_custom_login(self):
        response = self.client.get('/cyberscan/scan/', follow=False)

        self.assertEqual(response.status_code, 302)
        self.assertIn('/authentication/login/', response.url)
        self.assertNotIn('/accounts/login/', response.url)
