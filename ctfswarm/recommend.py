"""按模型战绩给每个题型推荐模型（也可在"自动"模式下直接用于路由）。

评分：解出率用拉普拉斯平滑 (解出+1)/(尝试+2)，避免 1 次尝试 1 次解出就被当成 100%。
"性价比优先"：解出数 /(尝试数+1) 再除以每次尝试的平均花费（+1 美分，免得除以 0）。一次都没解出过的模型不参与
（没有"每解花费"可言，否则便宜但解不出题的模型会排到最前面）；没配单价的模型花费按 0 算，和其它模型用同一个公式。
"""
from __future__ import annotations

GOALS = ("rate", "value")


def _smoothed(solved: int, attempts: int) -> float:
    return (solved + 1) / (attempts + 2)


def recommend(stats: list, profiles: list, min_attempts: int = 3, goal: str = "rate") -> dict:
    """stats：bb.model_stats() 的结果；profiles：list[ModelProfile]。
    返回 {题型: {profile, model, attempts, solved, solve_rate, cost_per_attempt, score}}。"""
    by_model = {}
    for p in profiles:
        by_model.setdefault(p.endpoint.model, p.id)       # 同名模型取第一个配置
    best: dict = {}
    for r in stats:
        pid = by_model.get(r.get("model"))
        attempts = int(r.get("attempts") or 0)
        if not pid or attempts < max(1, int(min_attempts)):
            continue
        solved = int(r.get("solved") or 0)
        cpa = float(r.get("cost_usd") or 0) / attempts
        if goal == "value":
            if solved <= 0:
                continue
            score = (solved / (attempts + 1)) / (cpa + 0.01)
        else:
            score = _smoothed(solved, attempts)
        cat = r.get("category") or "unknown"
        cur = best.get(cat)
        if cur is None or score > cur["score"] or (score == cur["score"] and cpa < cur["cost_per_attempt"]):
            best[cat] = {"profile": pid, "model": r.get("model"), "attempts": attempts, "solved": solved,
                         "solve_rate": solved / attempts, "cost_per_attempt": cpa, "score": score}
    return best
