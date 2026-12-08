# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import os
import boto3
import json
import re
import sys
from botocore.config import Config

inference_profile = os.getenv(
    "INFERENCE_PROFILE", "global.anthropic.claude-sonnet-4-5-20250929-v1:0"
)
try:
    model_id = json.loads(inference_profile)
except json.JSONDecodeError:
    model_id = inference_profile

# Language name in English (for example "Brazilian Portuguese"). Terraform sets it
# from var.bedrock_summary_language.
summary_language = os.getenv("SUMMARY_LANGUAGE", "English")

# maxTokens caps reasoning (thinking) and answer together. Models that think by default
# (Sonnet 5, Opus 5 and later) spend more reasoning tokens on a large plan, and the answer
# is two sections (summary and detailed report). With 16000 a large plan ended with
# stopReason max_tokens and no answer text at all. 32000 is within the output limit of the
# Claude models this pipeline supports.
MAX_TOKENS = 32000

# AWS recommends a read timeout of at least 60 minutes for Claude inference calls
# (the botocore default is 60 seconds, which long thinking can exceed).
READ_TIMEOUT_SECONDS = 3600

# Logs produced by the Validation-Plan build, all required.
LOG_FILES = ["scp.log", "rcp.log", "declarative.log", "tf.log"]

# The approval summary becomes the CustomData of the manual approval action, and
# CodePipeline limits action configuration values to 1000 characters:
# https://docs.aws.amazon.com/codepipeline/latest/userguide/limits.html
APPROVAL_MAX_CHARACTERS = 1000

# The SNS Publish Subject must be shorter than 100 characters and contain no line breaks:
# https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
SNS_SUBJECT_MAX_CHARACTERS = 99
REPORT_SUBJECT = "AWS Organizations policy changes awaiting approval"
REPORT_TITLE = "AWS Organizations policy change report"
REPORT_FOOTER = (
    "Approve or reject this change in the CodePipeline console. "
    "The approval request email contains the review link."
)


def load_prompt():
    with open("../bedrock-prompt/prompt.txt", "r", encoding="utf-8") as file:
        return file.read().replace("{{SUMMARY_LANGUAGE}}", summary_language)


def concatenate_logs():
    parent_dir = "."
    concatenated_logs = ""
    for log_file in LOG_FILES:
        file_path = os.path.join(parent_dir, log_file)
        if os.path.exists(file_path):
            with open(file_path, "r") as file:
                concatenated_logs += file.read() + "\n\n"
        else:
            print(f"Warning: {log_file} not found in the parent directory.")
            sys.exit(1)
    return concatenated_logs


def query_bedrock(prompt, disable_thinking=False):
    bedrock = boto3.client(
        service_name="bedrock-runtime",
        config=Config(read_timeout=READ_TIMEOUT_SECONDS),
    )
    # Converse API: one request/response format for every Bedrock model.
    # Sampling parameters (temperature, top_p, top_k) are intentionally omitted:
    # Claude Opus 4.7 and newer models reject them with
    # "ValidationException: `temperature` is deprecated for this model."
    request = {
        "modelId": model_id,
        "messages": [{"role": "user", "content": [{"text": prompt}]}],
        "inferenceConfig": {"maxTokens": MAX_TOKENS},
    }
    if disable_thinking:
        # Retry path only: a summary needs no reasoning, so give the whole budget to the answer.
        request["additionalModelRequestFields"] = {"thinking": {"type": "disabled"}}
    response = bedrock.converse_stream(**request)
    full_response = ""
    stop_reason = None
    for event in response["stream"]:
        if "contentBlockDelta" in event:
            # Keep only the answer text; reasoning (thinking) deltas are skipped.
            full_response += event["contentBlockDelta"]["delta"].get("text", "")
        elif "messageStop" in event:
            stop_reason = event["messageStop"].get("stopReason")
    if stop_reason not in ("end_turn", "stop_sequence"):
        print(
            f"Warning: model stopped with reason '{stop_reason}'. The summary may be incomplete."
        )
    return full_response, stop_reason


def has_sections(text):
    return all(
        re.search(rf"<{tag}>(.*?)</{tag}>", text, re.DOTALL)
        for tag in ("approval_summary", "detailed_report")
    )


def parse_sections(text):
    """
    Return (approval_summary, detailed_report) extracted from the tagged sections
    of the model response. Exit 1 when a section is missing.
    """
    sections = {}
    for tag in ("approval_summary", "detailed_report"):
        match = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.DOTALL)
        if match is None:
            print(f"Error: the model response has no <{tag}> section. Full response:")
            print(text)
            sys.exit(1)
        sections[tag] = match.group(1).strip()
    return sections["approval_summary"], sections["detailed_report"]


def cap_summary(text, limit):
    """
    Return text unchanged when it fits in limit characters; otherwise cut it at the
    last whitespace before limit - 3 and append '...'. Counts characters, not bytes.
    """
    if len(text) <= limit:
        return text
    cut = max(text.rfind(" ", 0, limit - 3), text.rfind("\n", 0, limit - 3))
    if cut <= 0:
        cut = limit - 3
    return text[:cut].rstrip() + "..."


def build_report(detailed):
    header = [
        REPORT_TITLE,
        f"Pipeline: {os.getenv('CODEBUILD_INITIATOR', 'n/a')}",
        f"Build: {os.getenv('CODEBUILD_BUILD_ID', 'n/a')}",
        f"Commit: {os.getenv('CODEBUILD_RESOLVED_SOURCE_VERSION', 'n/a')}",
        f"Language: {summary_language}",
    ]
    return "\n".join(header) + "\n\n" + detailed + "\n\n" + REPORT_FOOTER + "\n"


def publish_report(report):
    topic_arn = os.getenv("REPORT_TOPIC_ARN")
    if not topic_arn:
        print(
            "REPORT_TOPIC_ARN is not set; the detailed report was written to report.txt and not published."
        )
        return
    subject = REPORT_SUBJECT.replace("\n", " ")[:SNS_SUBJECT_MAX_CHARACTERS]
    sns = boto3.client("sns")
    sns.publish(TopicArn=topic_arn, Subject=subject, Message=report)
    print(f"Detailed report published to {topic_arn}")


def print_banner(title, text):
    print("####################################")
    print(f"######## {title} #######")
    print("####################################")
    print()
    print()
    print(text)
    print()


def main():
    prompt = load_prompt()
    pipeline_logs = concatenate_logs()
    prompt += pipeline_logs
    prompt += "\n</Pipeline Logs>"
    # The logs are in English and can be long, so repeat the language after them.
    prompt += f"\n\nWrite your entire response in {summary_language}."
    response, stop_reason = query_bedrock(prompt)
    if stop_reason == "max_tokens" and not has_sections(response):
        # The budget ran out before both sections were written, typically because
        # reasoning used it. Retry once with reasoning disabled.
        print("Warning: retrying once with thinking disabled.")
        response, stop_reason = query_bedrock(prompt, disable_thinking=True)
    approval, detailed = parse_sections(response)
    summary = cap_summary(approval, APPROVAL_MAX_CHARACTERS)
    if len(summary) < len(approval):
        print(
            f"Warning: the approval summary had {len(approval)} characters and was "
            f"truncated to {len(summary)} (limit {APPROVAL_MAX_CHARACTERS})."
        )
    report = build_report(detailed)
    # Spanish and Portuguese summaries contain non-ASCII characters (for example "ç", "ñ").
    with open("summary.txt", "w", encoding="utf-8") as file:
        file.write(summary)
    with open("report.txt", "w", encoding="utf-8") as file:
        file.write(report)
    print_banner("Gen AI Approval Summary", summary)
    print_banner("Gen AI Detailed Report", report)
    publish_report(report)


if __name__ == "__main__":
    main()
