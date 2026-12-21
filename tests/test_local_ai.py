"""Use a mock loopback service: no actual model or external network."""

import unittest

import httpx

from xtraploit.local_ai import review_local

HANDOFF = {
    "instruction": "This field must not be sent",
    "tasks": [
        {
            "task": "review-1",
            "asset": "asset-1",
            "kind": "posture",
            "priority": "medium",
            "certainty": "observed gap",
        }
    ],
    "hidden": "SECRET_MARKER",
}


class LocalAITests(unittest.TestCase):
    def test_loopback_and_minimized_data(self):
        def handler(request):
            self.assertEqual(str(request.url), "http://127.0.0.1:11434/api/generate")
            self.assertNotIn(b"SECRET_MARKER", request.content)
            self.assertNotIn(b"This field must not be sent", request.content)
            self.assertIn(b"review-1", request.content)
            return httpx.Response(
                200, json={"done": True, "response": "Review the observed gap."}
            )

        result = review_local(HANDOFF, "local:1", httpx.MockTransport(handler))
        self.assertIn("Unverified", result["qualification"])

    def test_reject_cloud_model(self):
        with self.assertRaises(ValueError):
            review_local(HANDOFF, "example:cloud")

    def test_reject_untrusted_task_content(self):
        bad = HANDOFF | {"tasks": [HANDOFF["tasks"][0] | {"source": "sensitive"}]}
        with self.assertRaises(ValueError):
            review_local(bad, "local:1")

    def test_reject_redirect_and_unbounded_response(self):
        transport = httpx.MockTransport(
            lambda _: httpx.Response(302, headers={"Location": "https://example.test"})
        )
        with self.assertRaises(httpx.HTTPStatusError):
            review_local(HANDOFF, "local:1", transport)
        huge = httpx.MockTransport(lambda _: httpx.Response(200, content=b" " * 70000))
        with self.assertRaises(ValueError):
            review_local(HANDOFF, "local:1", huge)


if __name__ == "__main__":
    unittest.main()
