import json

def compute_prf(path):
    # 以 1 为正类
    POS_LABEL = 1

    tp = 0  # 预测为正，且真实为正
    fp = 0  # 预测为正，真实为负
    fn = 0  # 预测为负，真实为正
    tn = 0  # 预测为负，真实为负（如果不关心可以不算）

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            item = json.loads(line)
            target = item["target"]
            res = item["res"]

            if res == POS_LABEL and target == POS_LABEL:
                tp += 1
            elif res == POS_LABEL and target != POS_LABEL:
                fp += 1
            elif res != POS_LABEL and target == POS_LABEL:
                fn += 1
            else:
                tn += 1

    # 避免除零错误
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall    = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1        = (2 * precision * recall / (precision + recall)
                 if (precision + recall) > 0 else 0.0)

    return {
        "P": precision,
        "R": recall,
        "F1": f1,
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
    }


if __name__ == "__main__":
    result = compute_prf("result.jsonl")
    print("Precision (P):", result["P"])
    print("Recall    (R):", result["R"])
    print("F1            :", result["F1"])
    # 如果需要，也可以打印混淆矩阵：
    # print("TP:", result["TP"], "FP:", result["FP"],
    #       "FN:", result["FN"], "TN:", result["TN"])
