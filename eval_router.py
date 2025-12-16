"""
eval_router.py

对 agent_router.py 的 CWE 分类效果进行评估。

评估方法：
1. 路由召回率 (Routing Recall): 真实CWE是否被包含在预测的CWE列表中
2. 路由精确率 (Routing Precision): 预测列表中的CWE有多少是正确的
3. 每种CWE类型的命中率
4. 混淆矩阵分析

分类设计：
- 五种主要CWE: CWE-787, CWE-125, CWE-703, CWE-476, CWE-416
- 其他CWE归类为 "other"
"""

import json
import argparse
from collections import defaultdict
from typing import List, Dict, Set, Tuple
from tqdm import tqdm

from agent_router import detect_possible_cwes


# 支持的 CWE 类型
SUPPORTED_CWES = ["CWE-787", "CWE-125", "CWE-703", "CWE-476", "CWE-416"]


def normalize_cwe(cwe_list: List[str]) -> Tuple[Set[str], bool]:
    """
    将 CWE 列表标准化为支持的类别。
    
    返回:
        - 标准化后的 CWE 集合 (仅包含支持的 CWE)
        - 是否包含 "other" 类型 (即不在支持列表中的 CWE)
    """
    normalized = set()
    has_other = False
    
    for cwe in cwe_list:
        cwe = cwe.strip().upper()
        if not cwe.startswith("CWE-"):
            cwe = f"CWE-{cwe}"
        
        if cwe in SUPPORTED_CWES:
            normalized.add(cwe)
        else:
            has_other = True
    
    return normalized, has_other


def load_dataset(filepath: str, limit: int = None) -> List[Dict]:
    """加载数据集"""
    data = []
    with open(filepath, 'r', encoding='utf-8') as f:
        for i, line in enumerate(f):
            if limit and i >= limit:
                break
            item = json.loads(line)
            data.append(item)
    return data


class RouterEvaluator:
    """路由器评估器"""
    
    def __init__(self):
        self.results = []
        
        # 统计指标
        self.total_samples = 0
        self.supported_samples = 0  # 真实CWE在支持列表中的样本
        self.other_samples = 0      # 真实CWE为other的样本
        
        # 召回率统计
        self.correct_recall = 0     # 召回正确的样本数
        self.exact_match = 0        # 完全匹配的样本数
        
        # 每种CWE的统计
        self.cwe_stats = {cwe: {"tp": 0, "fp": 0, "fn": 0, "total": 0} 
                         for cwe in SUPPORTED_CWES + ["other"]}
        
        # 混淆矩阵: confusion[真实类别][预测类别]
        self.confusion = defaultdict(lambda: defaultdict(int))
        
        # 预测为空的统计
        self.empty_predictions = 0
        self.correct_empty = 0  # 真实为other时预测为空
        
    def evaluate_sample(self, true_cwes: List[str], pred_cwes: List[str], idx: int = None):
        """评估单个样本"""
        self.total_samples += 1
        
        # 标准化
        true_set, has_other = normalize_cwe(true_cwes)
        pred_set = set(pred_cwes) if pred_cwes else set()
        
        # 记录结果
        result = {
            "idx": idx,
            "true_cwes": list(true_set) + (["other"] if has_other else []),
            "pred_cwes": list(pred_set),
            "true_raw": true_cwes,
        }
        
        # 判断是 supported 还是 other
        if true_set:
            self.supported_samples += 1
            
            # 计算召回 (真实的CWE是否被预测到)
            if true_set.issubset(pred_set):
                self.correct_recall += 1
                result["recall_correct"] = True
            else:
                result["recall_correct"] = False
            
            # 计算完全匹配
            if true_set == pred_set:
                self.exact_match += 1
                result["exact_match"] = True
            else:
                result["exact_match"] = False
                
            # 每种CWE的统计
            for cwe in SUPPORTED_CWES:
                if cwe in true_set:
                    self.cwe_stats[cwe]["total"] += 1
                    if cwe in pred_set:
                        self.cwe_stats[cwe]["tp"] += 1
                    else:
                        self.cwe_stats[cwe]["fn"] += 1
                elif cwe in pred_set:
                    self.cwe_stats[cwe]["fp"] += 1
            
            # 混淆矩阵 (取第一个真实CWE作为主类别)
            main_true_cwe = list(true_set)[0]
            if pred_set:
                for pred_cwe in pred_set:
                    self.confusion[main_true_cwe][pred_cwe] += 1
            else:
                self.confusion[main_true_cwe]["empty"] += 1
                
        else:
            # 真实CWE是other
            self.other_samples += 1
            self.cwe_stats["other"]["total"] += 1
            
            if not pred_set:
                # 预测为空，对于other来说是正确的
                self.correct_empty += 1
                self.cwe_stats["other"]["tp"] += 1
                result["recall_correct"] = True
            else:
                # 预测了具体CWE，但真实是other
                self.cwe_stats["other"]["fn"] += 1
                for cwe in pred_set:
                    self.cwe_stats[cwe]["fp"] += 1
                result["recall_correct"] = False
            
            # 混淆矩阵
            if pred_set:
                for pred_cwe in pred_set:
                    self.confusion["other"][pred_cwe] += 1
            else:
                self.confusion["other"]["empty"] += 1
        
        # 空预测统计
        if not pred_set:
            self.empty_predictions += 1
            
        self.results.append(result)
        return result
    
    def compute_metrics(self) -> Dict:
        """计算总体指标"""
        metrics = {}
        
        # 总体指标
        metrics["total_samples"] = self.total_samples
        metrics["supported_samples"] = self.supported_samples
        metrics["other_samples"] = self.other_samples
        
        # 召回率 (对于 supported samples)
        if self.supported_samples > 0:
            metrics["routing_recall"] = self.correct_recall / self.supported_samples
            metrics["exact_match_rate"] = self.exact_match / self.supported_samples
        else:
            metrics["routing_recall"] = 0
            metrics["exact_match_rate"] = 0
        
        # 空预测统计
        metrics["empty_predictions"] = self.empty_predictions
        metrics["correct_empty_rate"] = (self.correct_empty / self.other_samples 
                                          if self.other_samples > 0 else 0)
        
        # 每种CWE的指标
        metrics["per_cwe"] = {}
        for cwe in SUPPORTED_CWES + ["other"]:
            stats = self.cwe_stats[cwe]
            tp, fp, fn, total = stats["tp"], stats["fp"], stats["fn"], stats["total"]
            
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0
            f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
            
            metrics["per_cwe"][cwe] = {
                "total": total,
                "tp": tp,
                "fp": fp,
                "fn": fn,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1": round(f1, 4)
            }
        
        # 宏平均 (对支持的CWE)
        precisions = [metrics["per_cwe"][cwe]["precision"] for cwe in SUPPORTED_CWES 
                      if metrics["per_cwe"][cwe]["total"] > 0]
        recalls = [metrics["per_cwe"][cwe]["recall"] for cwe in SUPPORTED_CWES 
                   if metrics["per_cwe"][cwe]["total"] > 0]
        
        metrics["macro_precision"] = round(sum(precisions) / len(precisions), 4) if precisions else 0
        metrics["macro_recall"] = round(sum(recalls) / len(recalls), 4) if recalls else 0
        
        return metrics
    
    def print_report(self):
        """打印评估报告"""
        metrics = self.compute_metrics()
        
        print("\n" + "=" * 60)
        print("              路由器评估报告 (Router Evaluation Report)")
        print("=" * 60)
        
        print(f"\n【数据集统计】")
        print(f"  总样本数: {metrics['total_samples']}")
        print(f"  支持的CWE样本数: {metrics['supported_samples']}")
        print(f"  其他CWE样本数: {metrics['other_samples']}")
        
        print(f"\n【总体指标】")
        print(f"  路由召回率 (Routing Recall): {metrics['routing_recall']:.4f}")
        print(f"    - 衡量真实CWE是否被包含在预测列表中")
        print(f"  完全匹配率 (Exact Match Rate): {metrics['exact_match_rate']:.4f}")
        print(f"    - 衡量预测CWE与真实CWE完全一致")
        print(f"  宏平均精确率 (Macro Precision): {metrics['macro_precision']:.4f}")
        print(f"  宏平均召回率 (Macro Recall): {metrics['macro_recall']:.4f}")
        
        print(f"\n【空预测统计】")
        print(f"  空预测数量: {metrics['empty_predictions']}")
        print(f"  Other类正确率: {metrics['correct_empty_rate']:.4f}")
        
        print(f"\n【各CWE类型指标】")
        print("-" * 60)
        print(f"{'CWE类型':<12} {'样本数':>8} {'TP':>6} {'FP':>6} {'FN':>6} {'P':>8} {'R':>8} {'F1':>8}")
        print("-" * 60)
        
        for cwe in SUPPORTED_CWES + ["other"]:
            stats = metrics["per_cwe"][cwe]
            print(f"{cwe:<12} {stats['total']:>8} {stats['tp']:>6} {stats['fp']:>6} "
                  f"{stats['fn']:>6} {stats['precision']:>8.4f} {stats['recall']:>8.4f} {stats['f1']:>8.4f}")
        
        print("-" * 60)
        
        # 打印混淆矩阵
        print(f"\n【混淆矩阵】(行=真实, 列=预测)")
        all_labels = SUPPORTED_CWES + ["other", "empty"]
        
        # 表头
        title = "真实/预测"
        header = f"{title:<12}"
        for label in all_labels:
            short_label = label.replace("CWE-", "")[:6]
            header += f"{short_label:>8}"
        print(header)
        print("-" * (12 + 8 * len(all_labels)))
        
        for true_label in SUPPORTED_CWES + ["other"]:
            row = f"{true_label:<12}"
            for pred_label in all_labels:
                count = self.confusion[true_label][pred_label]
                row += f"{count:>8}"
            print(row)
        
        print("=" * 60)
        
        return metrics
    
    def save_results(self, filepath: str):
        """保存详细结果"""
        metrics = self.compute_metrics()
        output = {
            "metrics": metrics,
            "results": self.results
        }
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(output, f, ensure_ascii=False, indent=2)
        print(f"\n详细结果已保存到: {filepath}")


def main():
    parser = argparse.ArgumentParser(description="评估 agent_router 的 CWE 分类效果")
    parser.add_argument("--data", type=str, default="data/primevul_test_paired.jsonl",
                        help="数据集路径")
    parser.add_argument("--limit", type=int, default=None,
                        help="限制评估的样本数量 (用于快速测试)")
    parser.add_argument("--output", type=str, default="eval_router_results.json",
                        help="输出结果文件路径")
    parser.add_argument("--only-vulnerable", action="store_true",
                        help="仅评估有漏洞的样本 (target=1)")
    
    args = parser.parse_args()
    
    print(f"加载数据集: {args.data}")
    data = load_dataset(args.data, args.limit)
    print(f"加载了 {len(data)} 条样本")
    
    # 过滤
    if args.only_vulnerable:
        data = [item for item in data if item.get("target") == 1]
        print(f"过滤后有 {len(data)} 条有漏洞样本")
    
    evaluator = RouterEvaluator()
    
    # 评估
    errors = []
    for item in tqdm(data, desc="评估中"):
        idx = item.get("idx")
        code = item.get("func", "")
        true_cwes = item.get("cwe", [])
        
        # 确保 true_cwes 是列表
        if isinstance(true_cwes, str):
            true_cwes = [true_cwes]
        
        try:
            pred_cwes = detect_possible_cwes(code)
            evaluator.evaluate_sample(true_cwes, pred_cwes, idx)
        except Exception as e:
            errors.append({"idx": idx, "error": str(e)})
            # 将错误样本作为空预测处理
            evaluator.evaluate_sample(true_cwes, [], idx)
    
    # 打印报告
    metrics = evaluator.print_report()
    
    # 打印错误
    if errors:
        print(f"\n【错误统计】")
        print(f"  发生错误的样本数: {len(errors)}")
        if len(errors) <= 10:
            for err in errors:
                print(f"    - idx {err['idx']}: {err['error'][:100]}")
    
    # 保存结果
    evaluator.save_results(args.output)


if __name__ == "__main__":
    main()

