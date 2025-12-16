# common_agent.py
import json
from typing import Any, Dict
import sys
sys.path.append("..")

from tools import llm_tool

PROMPT_SIMPLE = """
Your task: Analyze the following code and determine whether it contains a vulnerability.

You should perform detailed reasoning internally, but do not output the reasoning process; only provide the final judgment.

Output format requirements (must be valid JSON, and the object should contain only the following two fields):
{{
  "vuln": 0 or 1,   // 1 means there is a vulnerability, 0 means it does not exist or evidence is insufficient
  "reason": "Explain why you made this judgment, focusing on key code locations and trigger conditions"
}}

The code to be analyzed is as follows:

```code
{code}
Now please output only the JSON object described above, and do not output any other text.
"""

def build_prompt(code: str) -> str:
    return PROMPT_SIMPLE.format(code=code)


def _extract_json_object(text: str) -> str:
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"Cannot locate JSON object in LLM output: {text!r}")
    return text[start : end + 1]


def _parse_vuln_flag(response_text: str) -> Dict[str, Any]:
    json_str = _extract_json_object(response_text)
    obj: Any = json.loads(json_str)

    if "vuln" not in obj:
        raise ValueError(f"'vuln' field not found in JSON: {obj}")

    vuln_val = obj["vuln"]
    reason = obj.get("reason", "")

    return {
        "vuln": bool(vuln_val),
        "reason": reason,
    }


def detect(code: str):
    prompt = build_prompt(code)

    # Use the already implemented llm_tool.chat_completion function
    try:
        llm_output = llm_tool.chat_completion(prompt)
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"llm_tool.chat_completion call failed: {e}") from e

    try:
        return _parse_vuln_flag(llm_output)
    except Exception as e:  # noqa: BLE001
        # You can also change this to directly return False or log according to your needs
        raise RuntimeError(f"Failed to parse LLM output: {e}\nRaw output: {llm_output!r}") from e
