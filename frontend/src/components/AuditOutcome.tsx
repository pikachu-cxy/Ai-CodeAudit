import type { Advisory } from "../api";

export function coverageLabel(value: string) {
  const names: Record<string, string> = {
    covered: "已读取目标文件", partial: "部分取证", uncovered: "未取证",
    deterministic_verified: "规则取证", deterministic_uncovered: "规则未取证",
    duplicate_call: "重复请求已拦截", no_progress: "连续无进展", tool_failures: "工具连续失败",
    history_limit: "对话长度超限", invalid_output: "输出无效", budget_exhausted: "预算不足", cancelled: "已取消",
    source_changed: "源码变化", exception: "执行异常", fallback_timeout: "模型超时",
    fallback_verified: "降级规则取证", fallback_uncovered: "降级未取证", model_failed: "模型失败",
    fallback_error: "模型异常", legacy: "历史记录",
  };
  return names[value] ?? "未知";
}

export function AdvisoryPanel({ data }: { data?: Advisory | null }) {
  if (!data) return null;
  return <section className="my-3 space-y-2 rounded-lg border border-surface-border p-3 text-xs">
    <h4 className="font-medium">AI 辅助意见 · {data.evidence_rows} 条证据索引{data.truncated ? "（仅前 80 条）" : ""}</h4>
    {(["reviewer", "reporter"] as const).map(key => {
      const item = data[key];
      if (!item) return null;
      return <div key={key}>
        <strong>{key === "reviewer" ? "复核建议" : "报告摘要"} · {item.status === "completed" ? "已生成" : item.status === "skipped" ? "已跳过" : "失败"}</strong>
        <p className="whitespace-pre-wrap break-words">{item.text}</p>
        {item.facts && <p>引用事实编号 {item.facts.join("、")}</p>}
      </div>;
    })}
    <p className="text-[var(--text-muted)]">基于运行结束时的记录，人工复核状态以结果库为准。</p>
  </section>;
}
