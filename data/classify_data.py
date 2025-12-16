import json

CWE = "CWE-416"

def filter_jsonl(input_path, output_path):
    with open(input_path, 'r', encoding='utf-8') as fin, \
         open(output_path, 'w', encoding='utf-8') as fout:
        
        for line in fin:
            line = line.strip()
            if not line:
                continue
            
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue  # 跳过格式错误的行

            # 判断条件
            if CWE in [c.upper() for c in item.get("cwe", [])]:
                # 写回到新的 jsonl
                fout.write(json.dumps(item, ensure_ascii=False) + "\n")


# 示例调用
filter_jsonl("primevul_test_paired_with_func_name.jsonl", CWE + "_with_func_name.jsonl")
