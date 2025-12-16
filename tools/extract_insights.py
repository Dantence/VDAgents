# extract_insights.py
"""
从成对的漏洞代码数据集中抽取洞察。

数据集格式：primevul_test_paired.jsonl
- 第1个和第2个是一对，第3个和第4个是一对，以此类推
- 每一对代码只有微小差异，但一个有漏洞（target=1），一个没有（target=0）

本脚本使用 GPT-5 对每一对代码进行分析，抽取洞察：
- 分析为什么一个有漏洞，一个没有
- 提取一般性结论和检测指南
"""

import json
import os
from pathlib import Path
from typing import List, Dict, Any, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
from tqdm import tqdm

from tools.llm_tool import chat_completion, LLMError


# 洞察抽取的 Prompt
INSIGHT_EXTRACTION_PROMPT = """You are a world-class security researcher and code auditing expert. 

You are given a PAIR of code snippets from the same codebase:
- **VULNERABLE CODE** (contains a security vulnerability)
- **PATCHED CODE** (the fixed version without the vulnerability)

Your task is to analyze these two versions and extract valuable insights for vulnerability detection.

## Vulnerable Code:
```
{vulnerable_code}
```

## Patched Code (Fixed Version):
```
{patched_code}
```

## Additional Context:
- CVE: {cve}
- CWE: {cwe}
- CVE Description: {cve_desc}

## Your Analysis Should Include:

1. **Specific Difference Analysis**: What exact changes were made between the vulnerable and patched versions? Identify the specific lines or patterns that differ.

2. **Root Cause**: Why does the original code have a vulnerability? What security principle was violated?

3. **Fix Explanation**: How does the patch fix the vulnerability? What security mechanism was added or corrected?

4. **General Detection Pattern**: Extract a general pattern or rule that can help detect similar vulnerabilities in other codebases. This should be:
   - Language/framework agnostic where possible
   - Focused on the code pattern, not specific variable names
   - Actionable for static analysis or manual review

5. **Key Indicators**: List 3-5 specific code patterns or anti-patterns that indicate this type of vulnerability.

## Output Format:

Please provide your analysis in the following JSON format:
{{
    "difference_summary": "Brief summary of what changed between vulnerable and patched code",
    "root_cause": "Explanation of why the vulnerability exists",
    "fix_explanation": "How the patch addresses the vulnerability",
    "general_pattern": "A generalizable detection rule or pattern",
    "key_indicators": ["indicator1", "indicator2", "indicator3"],
    "detection_guidance": "Practical advice for detecting similar vulnerabilities",
    "severity_factors": "Factors that affect the severity of this vulnerability type"
}}

IMPORTANT: Output ONLY the JSON object, no additional text or markdown.
"""


def load_paired_data(data_path: str) -> List[Dict[str, Any]]:
    """
    加载成对数据集，返回成对的代码列表。
    
    返回格式: [
        {
            "vulnerable": {...},  # target=1 的条目
            "patched": {...},     # target=0 的条目
        },
        ...
    ]
    """
    pairs = []
    items = []
    
    with open(data_path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                items.append(json.loads(line))
    
    # 每两个一对
    for i in range(0, len(items), 2):
        if i + 1 >= len(items):
            break
            
        item1 = items[i]
        item2 = items[i + 1]
        
        # 确定哪个是有漏洞的，哪个是修复后的
        if item1.get("target") == 1 and item2.get("target") == 0:
            pairs.append({
                "vulnerable": item1,
                "patched": item2,
                "pair_idx": i // 2
            })
        elif item1.get("target") == 0 and item2.get("target") == 1:
            pairs.append({
                "vulnerable": item2,
                "patched": item1,
                "pair_idx": i // 2
            })
        else:
            print(f"Warning: Pair at index {i} does not have expected target values. "
                  f"item1.target={item1.get('target')}, item2.target={item2.get('target')}")
            # 仍然尝试处理，假设第一个是有漏洞的
            if item1.get("target") == 1:
                pairs.append({
                    "vulnerable": item1,
                    "patched": item2,
                    "pair_idx": i // 2
                })
    
    return pairs


def extract_insight_for_pair(pair: Dict[str, Any], model: str = "gpt-5") -> Optional[Dict[str, Any]]:
    """
    对一对代码抽取洞察。
    
    Args:
        pair: 包含 vulnerable 和 patched 代码的字典
        model: 使用的模型名称
        
    Returns:
        抽取的洞察字典，失败返回 None
    """
    vulnerable = pair["vulnerable"]
    patched = pair["patched"]
    
    # 构建 prompt
    prompt = INSIGHT_EXTRACTION_PROMPT.format(
        vulnerable_code=vulnerable.get("func", ""),
        patched_code=patched.get("func", ""),
        cve=vulnerable.get("cve", "Unknown"),
        cwe=vulnerable.get("cwe", ["Unknown"]),
        cve_desc=vulnerable.get("cve_desc", "No description available")
    )
    
    try:
        response = chat_completion(prompt, model=model, timeout=300)
        
        # 尝试解析 JSON
        # 移除可能的 markdown 代码块标记
        response = response.strip()
        if response.startswith("```json"):
            response = response[7:]
        if response.startswith("```"):
            response = response[3:]
        if response.endswith("```"):
            response = response[:-3]
        response = response.strip()
        
        insight = json.loads(response)
        
        # 添加元信息
        insight["cve"] = vulnerable.get("cve", "")
        insight["cwe"] = vulnerable.get("cwe", [])
        insight["project"] = vulnerable.get("project", "")
        insight["commit_id"] = vulnerable.get("commit_id", "")
        insight["vulnerable_func"] = vulnerable.get("func", "")
        insight["patched_func"] = patched.get("func", "")
        insight["vulnerable_idx"] = vulnerable.get("idx", -1)
        insight["patched_idx"] = patched.get("idx", -1)
        insight["pair_idx"] = pair.get("pair_idx", -1)
        
        return insight
        
    except json.JSONDecodeError as e:
        print(f"Failed to parse JSON for pair {pair.get('pair_idx')}: {e}")
        print(f"Response was: {response[:500]}...")
        return None
    except LLMError as e:
        print(f"LLM error for pair {pair.get('pair_idx')}: {e}")
        return None
    except Exception as e:
        print(f"Unexpected error for pair {pair.get('pair_idx')}: {e}")
        return None


def extract_insights(
    data_path: str,
    output_path: str,
    model: str = "gpt-5",
    max_workers: int = 4,
    start_idx: int = 0,
    end_idx: Optional[int] = None
) -> None:
    """
    主函数：从数据集中抽取洞察。
    
    Args:
        data_path: 输入数据集路径
        output_path: 输出 JSONL 文件路径
        model: 使用的模型名称
        max_workers: 并发线程数
        start_idx: 起始对索引
        end_idx: 结束对索引（不包含），None 表示处理到结尾
    """
    print(f"Loading paired data from {data_path}...")
    pairs = load_paired_data(data_path)
    print(f"Loaded {len(pairs)} pairs.")
    
    # 切片选择要处理的范围
    if end_idx is None:
        end_idx = len(pairs)
    pairs_to_process = pairs[start_idx:end_idx]
    print(f"Processing pairs from index {start_idx} to {end_idx} ({len(pairs_to_process)} pairs).")
    
    # 检查输出文件是否存在，如果存在则加载已处理的索引
    processed_indices = set()
    if os.path.exists(output_path):
        with open(output_path, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    item = json.loads(line)
                    processed_indices.add(item.get("pair_idx", -1))
        print(f"Found {len(processed_indices)} already processed pairs.")
    
    # 过滤已处理的
    pairs_to_process = [p for p in pairs_to_process if p["pair_idx"] not in processed_indices]
    print(f"Remaining pairs to process: {len(pairs_to_process)}")
    
    if not pairs_to_process:
        print("No pairs to process.")
        return
    
    # 使用线程池并发处理
    insights = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_pair = {
            executor.submit(extract_insight_for_pair, pair, model): pair
            for pair in pairs_to_process
        }
        
        for future in tqdm(as_completed(future_to_pair), total=len(future_to_pair), desc="Extracting insights"):
            pair = future_to_pair[future]
            try:
                insight = future.result()
                if insight:
                    insights.append(insight)
                    # 实时写入以防中断
                    with open(output_path, "a", encoding="utf-8") as f:
                        f.write(json.dumps(insight, ensure_ascii=False) + "\n")
            except Exception as e:
                print(f"Error processing pair {pair.get('pair_idx')}: {e}")
    
    print(f"Successfully extracted {len(insights)} insights.")
    print(f"Results saved to {output_path}")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="Extract vulnerability insights from paired code dataset")
    parser.add_argument("--input", "-i", type=str, 
                        default="data/primevul_test_paired.jsonl",
                        help="Input paired dataset path")
    parser.add_argument("--output", "-o", type=str,
                        default="data/vulnerability_insights.jsonl",
                        help="Output insights JSONL path")
    parser.add_argument("--model", "-m", type=str,
                        default="gpt-5",
                        help="Model to use for extraction")
    parser.add_argument("--workers", "-w", type=int,
                        default=4,
                        help="Number of concurrent workers")
    parser.add_argument("--start", "-s", type=int,
                        default=0,
                        help="Start pair index")
    parser.add_argument("--end", "-e", type=int,
                        default=None,
                        help="End pair index (exclusive)")
    
    args = parser.parse_args()
    
    extract_insights(
        data_path=args.input,
        output_path=args.output,
        model=args.model,
        max_workers=args.workers,
        start_idx=args.start,
        end_idx=args.end
    )


if __name__ == "__main__":
    main()

