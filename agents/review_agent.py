# review_agent.py
import json
from typing import Any, Dict, List
import sys

# Compatible with being called from upper-level scripts like mainDetect.py
sys.path.append("..")

from tools import llm_tool  # Assume the same path structure as common_agent

PROMPT_REVIEW = """
Your task: Based on the following information, review whether there is a vulnerability (make a normal judgment, do not deliberately lower or raise the false positive rate):

1. The target function code (code)
2. The static call context of this function in the project (code_context)
3. The preliminary results from multiple specialized agents (agent_results: each contains vuln and reason)
4. The project call graph (call_graph, provided as an image), which shows callers, callees, and call chains among functions/files

You should perform detailed reasoning internally, but do not output the reasoning process, only give the final conclusion.

---

## How to Analyze the Call Graph (Critical for Accurate Vulnerability Assessment)

The call graph is a powerful tool for understanding the actual runtime behavior of code. You MUST analyze it thoroughly using the following techniques:

### 1. Identify Data Flow Entry Points (Sources)
- Locate functions that receive external/user input: API handlers, request parsers, file readers, network receivers, command-line argument processors
- Trace backwards from the target function: which callers ultimately connect to these entry points?
- Determine if untrusted data can actually reach the target function through realistic call paths

### 2. Identify Sanitizers and Validators
- **Look for sanitization functions in the call chain**: functions with names like `sanitize`, `escape`, `encode`, `validate`, `filter`, `clean`, `normalize`, `check`, `verify`
- **Check if sanitizers are called BEFORE the dangerous sink**: if a sanitizer exists in the path between the source and sink, the vulnerability may be mitigated
- **Verify sanitizer coverage**: does the sanitizer handle ALL paths to the sink, or only some? If some paths bypass the sanitizer, the vulnerability still exists
- **Assess sanitizer adequacy**: is the sanitizer appropriate for the specific vulnerability type? (e.g., HTML escaping doesn't prevent SQL injection)

### 3. Identify Dangerous Sinks
- Locate sensitive functions called by or downstream from the target: `exec`, `eval`, `system`, `query`, `write`, `open`, `send`, file operations, database operations, command execution
- Check if tainted data can flow from the target function to these sinks without proper sanitization

### 4. Analyze Actual Execution Paths
- **Trace complete call chains**: from entry points → through intermediate functions → to dangerous sinks
- **Identify conditional branches**: some paths may only be executed under specific conditions; assess if these conditions are attacker-controllable
- **Check for dead code**: if the call graph shows no incoming edges to a function, it may be unreachable in practice
- **Consider indirect calls**: function pointers, virtual methods, callbacks may create paths not visible in static call graphs

### 5. Analyze Context and Preconditions
- **Look for guard functions**: authentication checks (`isAuthenticated`, `checkPermission`), authorization validation, input length limits
- **Check if guards are consistently applied**: all paths should go through necessary checks; one unguarded path is enough for exploitation
- **Identify wrapper functions**: sometimes a dangerous function is wrapped with safety checks; the wrapper may be safe even if the inner function is not

### 6. Cross-Function Data Flow Analysis
- Track how data transforms as it passes through multiple functions
- Identify if dangerous properties of data (e.g., user-controllable content) are preserved or neutralized across function boundaries
- Pay attention to data aggregation points where multiple sources merge

### 7. Practical Exploitability Assessment
- Even if a theoretical vulnerability path exists, consider:
  - Is the path reachable from external input?
  - Are there sufficient preconditions that an attacker cannot satisfy?
  - Does the call graph show the vulnerable code is actually used in the project?

---

## Review Principles

- You may refer to the opinions of previous agents, but you must make the final decision independently based on the code, context, and call graph.
- If the code logic, data flow, context, and call graph together clearly support a triggerable vulnerability on a realistic call path with insufficient sanitization, then set vuln = 1.
- If the call graph shows that:
  - All paths to the sink go through adequate sanitizers, OR
  - The suspicious path is not reachable from external input, OR
  - Necessary preconditions effectively prevent exploitation
  Then set vuln = 0.
- If the previous reasons are insufficient, too speculative, or the existence of a vulnerability cannot be confirmed from the code, context, and call graph, then output vuln = 0.
- Maintain "normal security review standards": neither overly conservative nor overly relaxed.

---

## Important Notes About the Call Graph Image

- You are given a `call_graph` image showing the function call relationships for the current target function.
- Use this image to more intuitively understand callers, callees, and call chains.
- Do NOT directly mention or output the `call_graph_path` itself in your response.
- Do NOT explicitly describe the image content in the final answer; only use it for your internal reasoning.

---

You must output a valid JSON (containing only the following two fields):
{{
  "vuln": 0 or 1,
  "reason": "Explain the basis of your final judgment (focus on whether sanitizers exist and are adequate, whether the path is reachable, etc.)"
}}

---

Here is the specific content:

[Target Function Code]
{code}

[Code Context] (may be empty):
{code_context}

[Preliminary Agent Detection Results] (JSON array, each element contains vuln and reason):
{agent_results}

The project call graph is provided as an image in this conversation. Integrate the call graph analysis into your reasoning to make a more accurate judgment.

Now output only the above JSON object, and do not output any other text.
"""


def build_prompt(
    code: str,
    code_context: str,
    agent_results: List[Dict[str, Any]],
) -> str:
    """
    Construct the prompt for the review stage.
    agent_results will be embedded in JSON format to help the model understand.
    call_graph_path is an image link (e.g., SVG/PNG) of the call graph, used to help
    the LLM more intuitively understand function call relationships.
    """
    agent_results_str = json.dumps(agent_results, ensure_ascii=False, indent=2)
    return PROMPT_REVIEW.format(
        code=code,
        code_context=code_context or "",
        agent_results=agent_results_str,
    )


def _extract_json_object(text: str) -> str:
    """
    Extract the first complete JSON object substring from the raw LLM output.
    Keep consistent with the implementation in common_agent.
    """
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"Cannot locate JSON object in LLM output: {text!r}")
    return text[start : end + 1]


def _parse_review_result(response_text: str) -> Dict[str, Any]:
    """
    Parse the LLM review result and return it in a normalized dict form:
    {
      "vuln": bool,
      "reason": str,
    }
    """
    json_str = _extract_json_object(response_text)
    obj: Any = json.loads(json_str)

    if "vuln" not in obj:
        raise ValueError(f"'vuln' field not found in JSON: {obj}")

    vuln_val = obj["vuln"]
    reason = obj.get("reason", "")

    # Support vuln being 0/1, True/False, etc.
    return {
        "vuln": bool(vuln_val),
        "reason": reason,
    }


def review_vulnerability(
    code: str,
    code_context: str,
    agent_results: List[Dict[str, Any]],
    call_graph_path: str,
) -> Dict[str, Any]:
    """
    Review the detection results of previous specialized agents.
    - code: source code of the function to analyze
    - code_context: static context of the function in the project (such as call stack, related functions, etc.), may be an empty string
    - agent_results: list of previous agent detections, each element is expected to be:
      {
        "vuln": bool,
        "reason": "..."
      }
    - call_graph: image of the call graph for this function, used by the LLM
      to better understand function call relationships.

    Return value:
    - True  means that after strict review, there is still a clear vulnerability
    - False means no vulnerability or insufficient evidence (tend to reduce false positives)
    """
    prompt = build_prompt(code, code_context, agent_results)

    # Call the underlying LLM tool, keeping the same call style as common_agent
    try:
        # llm_output = llm_tool.chat_completion_with_image(prompt, call_graph_path)
        llm_output = llm_tool.chat_completion(prompt)
    except Exception as e:  # noqa: BLE001
        # Raise an exception here to allow upper layers to handle/log it uniformly
        raise RuntimeError(f"llm_tool.chat_completion_with_image failed: {e}") from e

    try:
        parsed = _parse_review_result(llm_output)
    except Exception as e:  # noqa: BLE001
        # Likewise, raise an exception to avoid silent errors
        raise RuntimeError(
            f"Failed to parse LLM review output: {e}\nRaw output: {llm_output!r}"
        ) from e

    # Currently the caller only needs the final boolean conclusion
    return parsed
