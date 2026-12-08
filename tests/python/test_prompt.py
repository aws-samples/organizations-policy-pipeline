# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
End-to-end tests of source/bedrock-prompt/prompt.py run as a subprocess with the boto3 stub:
the Bedrock response comes from a file, the SNS publish call is captured to a file.
The approval summary must fit the 1000-character limit of CodePipeline action configuration
values (https://docs.aws.amazon.com/codepipeline/latest/userguide/limits.html) and the SNS
Subject must be shorter than 100 characters without line breaks
(https://docs.aws.amazon.com/sns/latest/api/API_Publish.html).
"""
import json
import os
import tempfile
import unittest

import helpers

SCRIPT = "../bedrock-prompt/prompt.py"
LOG_FILES = ["scp.log", "rcp.log", "declarative.log", "tf.log"]
TOPIC_ARN = "arn:aws:sns:us-east-1:111111111111:topic"
INFERENCE_PROFILE = '"global.anthropic.claude-sonnet-4-20250514-v1:0"'
LANGUAGES = ["English", "Spanish", "Brazilian Portuguese"]

# About 1,400 characters of Brazilian Portuguese with accents, bullet points only
OVERSIZE_SUMMARY_LINE = (
    "- Alteração na política guardduty-mgmt-baseline anexada à raiz r-1xxx: "
    "habilita a proteção de eventos S3 e logs de auditoria do EKS em todas as contas; "
    "atenção à configuração da região us-east-1 e às exceções da OU ou-1xxx-xxrryyzz."
)
OVERSIZE_SUMMARY = "## RESUMO\n" + "\n".join([OVERSIZE_SUMMARY_LINE] * 6)
SHORT_SUMMARY = "## RESUMO\n- Nova política scp-mgmt-example-account na conta 012345678901.\n- Risco baixo."

REPORT_TITLE = "VISÃO GERAL"
REPORT_PARAGRAPH = (
    "A política guardduty-mgmt-baseline passa a habilitar s3_data_events e\n"
    "eks_audit_logs para todas as contas abaixo da raiz r-1xxx. A simulação da\n"
    "política efetiva considera apenas as políticas gerenciadas por este pipeline.\n"
)
DETAILED_REPORT = (
    REPORT_TITLE + "\n" + "=" * len(REPORT_TITLE) + "\n" + REPORT_PARAGRAPH * 40
)


def tagged_response(summary=OVERSIZE_SUMMARY, report=DETAILED_REPORT, include_report=True):
    text = f"<approval_summary>\n{summary}\n</approval_summary>\n"
    if include_report:
        text += f"<detailed_report>\n{report}\n</detailed_report>\n"
    return text


class PromptTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.layout = helpers.make_layout(self._tmp.name)
        self.terraform_dir = os.path.join(self.layout, "source", "terraform")
        for log_file in LOG_FILES:
            with open(os.path.join(self.terraform_dir, log_file), "w", encoding="utf-8") as handle:
                handle.write(f"sample content of {log_file}\n")
        self.response_path = os.path.join(self.layout, "bedrock_response.txt")
        self.sns_capture = os.path.join(self.layout, "sns.jsonl")
        self.prompt_capture = os.path.join(self.layout, "prompt.txt")
        self.call_log = os.path.join(self.layout, "calls.jsonl")
        self.assertGreater(len(OVERSIZE_SUMMARY), 1300)
        self.assertLess(len(OVERSIZE_SUMMARY), 1500)
        self.assertGreater(len(DETAILED_REPORT), 5000)

    def tearDown(self):
        self._tmp.cleanup()

    def path(self, *parts):
        return os.path.join(self.terraform_dir, *parts)

    def read(self, name):
        with open(self.path(name), "r", encoding="utf-8") as handle:
            return handle.read()

    def run_prompt(self, response, language="English", topic_arn=TOPIC_ARN, sequence=None):
        with open(self.response_path, "w", encoding="utf-8") as handle:
            handle.write(response)
        scenario = {
            "bedrock_response_file": self.response_path,
            "sns_capture_file": self.sns_capture,
            "prompt_capture_file": self.prompt_capture,
        }
        if sequence is not None:
            scenario["bedrock_sequence"] = sequence
            scenario["bedrock_counter_file"] = os.path.join(self.layout, "bedrock_calls.txt")
        env = {
            "SUMMARY_LANGUAGE": language,
            "INFERENCE_PROFILE": INFERENCE_PROFILE,
            "CODEBUILD_INITIATOR": "codepipeline/org-policies",
            "CODEBUILD_BUILD_ID": "org-policies-validation:0000",
            "CODEBUILD_RESOLVED_SOURCE_VERSION": "183d57f",
            "AWS_STUB_CALL_LOG": self.call_log,
        }
        if topic_arn is None:
            env["REPORT_TOPIC_ARN"] = ""
        else:
            env["REPORT_TOPIC_ARN"] = topic_arn
        code, output, _ = helpers.run_processor(
            self.layout, [], env=env, scenario=scenario, script=SCRIPT, output_file=None
        )
        return code, output

    def published_messages(self):
        if not os.path.exists(self.sns_capture):
            return []
        with open(self.sns_capture, "r", encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def test_oversize_summary_is_capped_for_every_language(self):
        lengths = {}
        for language in LANGUAGES:
            with self.subTest(language=language):
                if os.path.exists(self.sns_capture):
                    os.remove(self.sns_capture)
                code, output = self.run_prompt(tagged_response(), language=language)
                self.assertEqual(code, 0, output)
                summary = self.read("summary.txt")
                report = self.read("report.txt")
                lengths[language] = len(summary)
                self.assertLessEqual(len(summary), 1000)
                self.assertTrue(summary.endswith("..."), summary[-20:])
                self.assertIn(f"truncated to {len(summary)}", output)
                self.assertTrue(report.startswith("AWS Organizations policy change report\n"), report[:80])
                self.assertIn("Pipeline: codepipeline/org-policies\n", report)
                self.assertIn("Build: org-policies-validation:0000\n", report)
                self.assertIn("Commit: 183d57f\n", report)
                self.assertIn(f"Language: {language}\n", report)
                self.assertIn(DETAILED_REPORT.strip(), report)
                self.assertTrue(
                    report.rstrip().endswith("The approval request email contains the review link."),
                    report[-120:],
                )
                self.assertGreater(len(report), len(summary))
                messages = self.published_messages()
                self.assertEqual(len(messages), 1, messages)
                self.assertEqual(messages[0]["TopicArn"], TOPIC_ARN)
                self.assertLess(len(messages[0]["Subject"]), 100)
                self.assertNotIn("\n", messages[0]["Subject"])
                self.assertEqual(messages[0]["Subject"], "AWS Organizations policy changes awaiting approval")
                self.assertEqual(messages[0]["Message"], report)
        print(f"\nsummary.txt lengths per language: {lengths}")

    def test_short_summary_is_written_unchanged(self):
        code, output = self.run_prompt(tagged_response(summary=SHORT_SUMMARY))
        self.assertEqual(code, 0, output)
        self.assertEqual(self.read("summary.txt"), SHORT_SUMMARY)
        self.assertNotIn("truncated", output)

    def test_without_topic_arn_the_report_is_not_published(self):
        code, output = self.run_prompt(tagged_response(), topic_arn=None)
        self.assertEqual(code, 0, output)
        self.assertFalse(os.path.exists(self.sns_capture))
        self.assertIn(
            "REPORT_TOPIC_ARN is not set; the detailed report was written to report.txt and not published.",
            output,
        )
        self.assertTrue(os.path.exists(self.path("report.txt")))

    def test_missing_declarative_log_fails(self):
        os.remove(self.path("declarative.log"))
        code, output = self.run_prompt(tagged_response())
        self.assertEqual(code, 1, output)
        self.assertIn("declarative.log not found", output)
        self.assertFalse(os.path.exists(self.path("summary.txt")))

    def test_missing_detailed_report_section_fails(self):
        response = tagged_response(include_report=False)
        code, output = self.run_prompt(response)
        self.assertEqual(code, 1, output)
        self.assertIn("no <detailed_report> section", output)
        self.assertIn(OVERSIZE_SUMMARY_LINE, output)
        self.assertFalse(os.path.exists(self.path("summary.txt")))
        self.assertFalse(os.path.exists(self.sns_capture))

    def converse_calls(self):
        with open(self.call_log, "r", encoding="utf-8") as handle:
            calls = [json.loads(line) for line in handle if line.strip()]
        return [c["kwargs"] for c in calls if c["operation"] == "ConverseStream"]

    def test_max_tokens_with_empty_response_retries_without_thinking(self):
        sequence = [
            {"text": "", "stop_reason": "max_tokens"},
            {"text": tagged_response(), "stop_reason": "end_turn"},
        ]
        code, output = self.run_prompt("", sequence=sequence)
        self.assertEqual(code, 0, output)
        calls = self.converse_calls()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["inferenceConfig"]["maxTokens"], 32000)
        self.assertNotIn("additionalModelRequestFields", calls[0])
        self.assertEqual(
            calls[1]["additionalModelRequestFields"], {"thinking": {"type": "disabled"}}
        )
        self.assertIn("retrying once with thinking disabled", output)
        self.assertLessEqual(len(self.read("summary.txt")), 1000)
        self.assertEqual(len(self.published_messages()), 1)

    def test_max_tokens_twice_fails_after_one_retry(self):
        sequence = [{"text": "", "stop_reason": "max_tokens"}]
        code, output = self.run_prompt("", sequence=sequence)
        self.assertEqual(code, 1, output)
        self.assertEqual(len(self.converse_calls()), 2)
        self.assertIn("no <approval_summary> section", output)
        self.assertFalse(os.path.exists(self.path("summary.txt")))

    def test_complete_response_makes_a_single_call(self):
        code, output = self.run_prompt(tagged_response())
        self.assertEqual(code, 0, output)
        self.assertEqual(len(self.converse_calls()), 1)

    def test_prompt_mentions_the_new_log_and_the_simulation_caveat(self):
        code, output = self.run_prompt(tagged_response(), language="Spanish")
        self.assertEqual(code, 0, output)
        with open(self.prompt_capture, "r", encoding="utf-8") as handle:
            prompt = handle.read()
        self.assertIn("declarative.log", prompt)
        self.assertIn("pipeline-managed", prompt)
        self.assertIn("<approval_summary>", prompt)
        self.assertIn("<detailed_report>", prompt)
        self.assertIn("sample content of tf.log", prompt)
        self.assertIn("Write your entire response in Spanish.", prompt)
        self.assertNotIn("{{SUMMARY_LANGUAGE}}", prompt)
        self.assertNotIn("Maximum response length", prompt)


if __name__ == "__main__":
    unittest.main()
