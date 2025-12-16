# mainDetect.py
from typing import List, Dict, Any, Optional
import json
import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from tools import code_enhance, get_func_name, static_tool, call_graph
from tools.build_insight_index import InsightIndex
from agents import common_agent, review_agent, detect_by_cwe
import agent_router

# 全局洞察索引实例（延迟加载）
_insight_index: Optional[InsightIndex] = None


def get_insight_index(index_path: str = "data/insight_index") -> Optional[InsightIndex]:
    """
    获取或初始化洞察索引实例（单例模式）。
    
    Args:
        index_path: 索引文件路径（不含扩展名）
        
    Returns:
        InsightIndex 实例，如果加载失败返回 None
    """
    global _insight_index
    
    if _insight_index is not None:
        return _insight_index
    
    # 检查索引文件是否存在
    if not os.path.exists(f"{index_path}.pkl"):
        print(f"Warning: Insight index not found at {index_path}.pkl")
        print("Run 'python tools/extract_insights.py' and 'python tools/build_insight_index.py' first.")
        return None
    
    try:
        _insight_index = InsightIndex(index_path=index_path)
        if _insight_index.load():
            print(f"Loaded insight index with {len(_insight_index.insights)} insights.")
            return _insight_index
        else:
            print("Failed to load insight index.")
            return None
    except Exception as e:
        print(f"Error loading insight index: {e}")
        return None


def retrieve_insights(code: str, top_k: int = 3) -> str:
    """
    根据代码召回相似的漏洞洞察。
    
    Args:
        code: 待检测的代码
        top_k: 召回数量
        
    Returns:
        格式化的洞察字符串，可直接添加到 prompt 中
    """
    index = get_insight_index()
    if index is None:
        return ""
    
    try:
        results = index.search(code, top_k=top_k, min_similarity=0.3)
        if not results:
            return ""
        return index.format_insights_for_prompt(results)
    except Exception as e:
        print(f"Error retrieving insights: {e}")
        return ""


def _run_agent_for_cwe(cwe_id: str, code: str, insights: str = "") -> Dict[str, Any]:
    """
    针对单个 CWE 调用对应的智能体 detect 方法。
    
    使用新的注册表机制，无需 if/elif 硬编码。
    如果有洞察，将其添加到代码前面供 LLM 参考。
    
    Args:
        cwe_id: CWE 标识符
        code: 待检测的代码
        insights: 召回的洞察字符串
    """
    # 如果有洞察，将其与代码合并
    if insights:
        enhanced_input = f"""
{insights}

---

## Target Code to Analyze:

```
{code}
```
"""
        return detect_by_cwe(cwe_id, enhanced_input)
    else:
        return detect_by_cwe(cwe_id, code)


def detect_vulnerability(code: str, file_path: str, func_name: str) -> Dict[str, Any]:
    """
    对单段代码进行漏洞检测。
    输入：原始代码字符串（例如来自 jsonl 中的 func 字段）
    输出：存在漏洞返回 True，否则 False
    """

    # 1. 安全导向的代码增强
    print("Start security-focused code enhancement...")
    enhanced_code = code_enhance.enhance_code_for_security(code)
    print("Enhanced code:")
    print(enhanced_code)

    # 2. 召回相似漏洞洞察
    print("Retrieving similar vulnerability insights...")
    insights = retrieve_insights(code, top_k=3)
    if insights:
        print("Retrieved insights:")
        print(insights[:500] + "..." if len(insights) > 500 else insights)
    else:
        print("No relevant insights found.")

    # 3. 获取可能存在的 CWE 列表
    cwe_list: List[str] = agent_router.detect_possible_cwes(enhanced_code)
    # print("Detected possible CWEs:")
    # print(cwe_list)

    # 4. 如果 CWE 列表为空，调用 common_agent 的 detect
    if not cwe_list:
        # 即使没有特定 CWE，也使用洞察
        if insights:
            enhanced_input = f"{insights}\n\n---\n\n## Target Code:\n\n```\n{enhanced_code}\n```"
            return {
                "vuln": bool(common_agent.detect(enhanced_input)),
                "reason": ""
            }
        return {
            "vuln": bool(common_agent.detect(enhanced_code)),
            "reason": ""
        }

    # 5. 根据 CWE 列表并发调用对应智能体（传入洞察）
    results = []

    # 使用线程池并发调用各个智能体
    with ThreadPoolExecutor(max_workers=len(cwe_list)) as executor:
        future_to_cwe = {
            executor.submit(_run_agent_for_cwe, cwe_id, enhanced_code, insights): cwe_id
            for cwe_id in cwe_list
        }

        for future in as_completed(future_to_cwe):
            try:
                result = future.result()
            except Exception:
                result = {}
            results.append(result)
    
    print("Agent results:")
    print(results)
    flag = False
    for res in results:
        if res.get("vuln", True):
            flag = True
            break

    if flag:
        # 复核结果
        # call_graph.generate_call_svg_from_code(code, func_name)
        # call_graph_path = "/home/dantence/Codes/VDAgents/graphs/" + func_name + ".png"
        call_graph_path = "https://pic7.fukit.cn/autoupload/km-cvBepc651xngpqBCEdtiO_OyvX7mIgxFBfDMDErs/default/graphs/" +func_name + ".png"
        # code_context = static_tool.get_caller_context(file_path, func_name)
        code_context = ""
        review_result = review_agent.review_vulnerability(code, code_context, results, call_graph_path)
        return review_result
    else:
        return {
            "vuln": False,
            "reason": ""
        }


if __name__ == "__main__":
    output_path = "result.jsonl"

    with open("data_125.jsonl", "r", encoding="utf-8") as f:
        for line in f:
            item = json.loads(line)
            code = item["func"]
            func_name = item["func_name"]
            path = "/home/dantence/Codes/VDAgents/file_content/" + item["project"] + "/" + str(item["file_hash"]) + ".txt"
            
            res = detect_vulnerability(code, path, func_name)

            out_item = {
                "idx": item.get("idx"),
                "target": item.get("target"),
                "res": 1 if res.get("vuln") else 0,
                "reason": res.get("reason", ""),
            }

            with open(output_path, "a", encoding="utf-8") as out_f:
                out_f.write(json.dumps(out_item, ensure_ascii=False) + "\n")
