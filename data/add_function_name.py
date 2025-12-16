import sys
import json
from pathlib import Path

sys.path.append("..")
from tools import get_func_name


def add_func_name_to_jsonl(input_path: str, output_path: str) -> None:
    input_path = Path(input_path)
    output_path = Path(output_path)

    # 如果你希望每次运行都重新生成文件，用 "w"
    # 如果你希望在已有文件后面继续追加，用 "a"
    mode = "w"

    with input_path.open("r", encoding="utf-8") as fin, \
         output_path.open(mode, encoding="utf-8") as fout:

        for line in fin:
            line = line.strip()
            if not line:
                continue  # 跳过空行

            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                # 遇到坏行时你可以选择跳过或打印日志，这里选择跳过
                continue

            func_code = obj.get("func")
            if func_code is not None:
                # 如果 get_func_name.get_func_name 需要 func 作为参数
                func_name = get_func_name.get_func_name(func_code)
            else:
                func_name = None

            obj["func_name"] = func_name

            # ✅ 解析完一个 json 就立刻写入一行到新的 jsonl 文件
            fout.write(json.dumps(obj, ensure_ascii=False) + "\n")
            # 如果想要“更实时”，可以加 flush
            # fout.flush()


if __name__ == "__main__":
    add_func_name_to_jsonl("primevul_test_paired.jsonl", "primevul_test_paired_with_func_name.jsonl.jsonl")
