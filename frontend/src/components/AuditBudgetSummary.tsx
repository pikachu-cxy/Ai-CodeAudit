import type { AuditCheck, DeepAuditTaskState } from "../api";

type Props = {
  config?: Pick<AuditCheck, "round_budget" | "sources">;
  rounds?: number;
  tokens?: number;
  shared: boolean;
  settings?: boolean;
};

export function AuditBudgetSummary({config, rounds, tokens, shared, settings}: Props) {
  const budget = config?.round_budget;
  const source = config?.sources?.rounds;
  const label = source === "scan" ? "扫描配置" : source === "project" ? "项目默认" : "系统默认";
  return <div className="space-y-1 text-xs leading-5">
    <div className="flex flex-wrap items-center gap-x-3">
      <strong className="text-sm">{settings ? "默认生效" : "本次上限"} {rounds ?? "—"} 轮</strong>
      {budget && <span>{label} {budget.requested} 轮 · 全局上限 {budget.ceiling} 轮</span>}
      {!settings && <a className="underline" href="/llm?tab=budget" target="_blank" rel="noopener noreferrer">AI 审计预算（管理员）</a>}
    </div>
    {shared && rounds != null && <p>多任务时，每项最多 <strong>{Math.ceil(rounds / 2)} 轮</strong>
      {tokens != null && <>、{Math.ceil(tokens / 2).toLocaleString()} Token</>}（总上限的一半，向上取整）。</p>}
  </div>;
}

export function taskSummary(task: DeepAuditTaskState) {
  const rounds = task.budget_usage?.llm_rounds;
  const summary = task.result_summary || "";
  // Old summaries counted successful responses only.
  return rounds == null ? summary : summary.replace(/^(工具 \d+ 次 \/ LLM )\d+ 轮/, (_, prefix) => prefix + rounds + " 轮");
}

export function stopReason(task: DeepAuditTaskState) {
  const usage = task.budget_usage;
  if (usage?.worker_stop_reason) return usage.worker_stop_reason;
  const stop = usage?.stop;
  if (stop) {
    const scope = stop.scope === "单项" ? "单任务" : stop.scope === "运行" ? "整次运行" : stop.scope;
    const dimension = ({llm_rounds:"模型轮次", total_tokens:"Token", tool_calls:"工具调用", seconds:"时间"} as Record<string,string>)[stop.dimension] ?? stop.dimension;
    if (stop.dimension === "llm_rounds" && stop.scope === "单项" && usage.llm_rounds != null) {
      return "单任务轮次已用完（" + usage.llm_rounds + "/" + stop.limit + " 轮）";
    }
    const detail = stop.required != null && stop.remaining != null
      ? "，剩余 " + stop.remaining + "，下次预计至少需要 " + stop.required : "";
    return scope + dimension + "预算不足（上限 " + stop.limit + detail + "）";
  }
  const reasons: Record<string,string> = {
    no_progress: "连续 3 轮没有新增记录或代码范围",
    duplicate_call: "已拦截重复的工具请求",
    tool_failures: "工具连续失败 3 次",
  };
  if (reasons[task.coverage]) return reasons[task.coverage];
  const summary = taskSummary(task);
  if (task.coverage === "invalid_output" || summary.includes("模型输出无效")) return "模型输出无效，未识别到有效指令";
  const reason = /TimeoutError/.test(summary) ? "模型请求超时" : "模型调用失败";
  if (task.coverage === "fallback_verified") return reason + "，已转为规则调查并取得证据";
  if (task.coverage === "fallback_uncovered") return reason + "，规则调查未取得证据";
  return summary || "未记录停止原因";
}
