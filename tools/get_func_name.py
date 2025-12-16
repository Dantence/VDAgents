from . import llm_tool

# -*- coding: utf-8 -*-

GET_FUNC_NAME_PROMPT = """
Given the following code, output the function name. Do not output anything else.
Example:
static MagickBooleanType GetEXIFProperty(const Image *image,
  const char *property) {{ ... }}
Output: GetEXIFProperty

Code:
{code}
"""

def get_func_name(code: str) -> str:
    prompt = GET_FUNC_NAME_PROMPT.format(code=code)
    result = llm_tool.chat_completion(prompt)
    return result

if __name__ == "__main__":
    sample_code = """
    def is_valid_email(email):
        import re
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$'
        return re.match(pattern, email) is not None
    """
    func_name = get_func_name(sample_code)
    print(func_name)
