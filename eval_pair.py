import json

def compute_metrics(path):
    pc = 0  # Pair-Correct
    pv = 0  # Pair-Vuln
    pb = 0  # Pair-Benign
    pr = 0  # Pair-Reverse
    
    with open(path, "r", encoding="utf-8") as f:
        lines = [json.loads(line) for line in f]

    assert len(lines) % 2 == 0, "数据行数不是偶数，每两行必须组成一对！"

    n = len(lines) // 2
    for i in range(0, len(lines), 2):
        a = lines[i]
        b = lines[i+1]

        target_pair = (a["target"], b["target"])
        res_pair = (a["res"], b["res"])

        # P-C：两条预测均正确
        if a["target"] == a["res"] and b["target"] == b["res"]:
            pc += 1

        # P-V：两条预测均为漏洞(1)
        if res_pair == (1, 1):
            pv += 1

        # P-B：两条预测均为正常(0)
        if res_pair == (0, 0):
            pb += 1

        # P-R：预测结果反转（1→0 或 0→1）
        # 注意：这里按预测结果判断
        if res_pair in [(1, 0), (0, 1)]:
            pr += 1

    return {
        "P-C": pc / n,
        "P-V": pv / n,
        "P-B": pb / n,
        "P-R": pr / n,
    }


if __name__ == "__main__":
    result = compute_metrics("result.jsonl")
    print("P-C:", result["P-C"])
    print("P-V:", result["P-V"])
    print("P-B:", result["P-B"])
    print("P-R:", result["P-R"])
