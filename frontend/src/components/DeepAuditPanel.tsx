import { sourceName } from "./AuditConfiguration";
import { AuditWorkspace, readable, runLabel } from "./AuditWorkspace";
import { useEffect, useRef, useState } from "react";
import {
  Ban,
  RefreshCw,
  Wrench,
} from "lucide-react";
import {
  api,
  type DeepAuditEvent,
  type DeepAuditPlannerResult,
  type DeepAuditRun,
  type DeepAuditSummary,
} from "../api";
import { formatDateTime } from "../shared/format";
import { type GraphDestination } from "./DeepAuditGraphs";
import { useAsyncData } from "../shared/hooks/useAsyncData";
import { KeyValueRow, MonoMeta, SectionCard, StatusPill } from "../shared/ui";
import { InlineMessage } from "../shared/ui/forms";

const EVENT_LABELS: Record<string, string> = {
  task_started: "任务开始",
  task_finished: "任务完成",
  tool_call: "只读工具调用",
  tool_rejected: "工具被拒绝",
  candidate_linked: "候选关联 Finding",
  llm_fallback: "LLM 降级",
};

const ACTIVE_RUN_STATES = ["pending", "planning", "running"];

type Notice = { tone: "success" | "error" | "info"; text: string };

function errText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function num(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function runTone(status: string): "success" | "accent" | "warning" | "danger" | "muted" {
  if (status === "completed") return "success";
  if (status === "failed") return "danger";
  if (status === "partial") return "warning";
  if (status === "cancelled") return "muted";
  if (status === "running" || status === "planning") return "accent";
  return "warning";
}

function short(value: string, max = 150): string {
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

function payloadPreview(payload: unknown): string {
  try {
    return short(JSON.stringify(payload ?? {}), 220);
  } catch {
    return String(payload ?? "");
  }
}

/* ------------------------------------------------------------------ *
 * Recorded planner status.
 * ------------------------------------------------------------------ */

const PLANNER_FALLBACK: Record<string, string> = {
  llm_not_configured: "LLM 未配置",
  invalid_plan_schema: "模型计划格式无效",
  plan_out_of_scope: "模型计划超出审计范围",
  task_limit_exceeded: "模型计划超过任务数上限",
  planner_prompt_exceeds_budget: "规划上下文超出预算",
  planner_budget_exhausted: "Planner 角色预算耗尽",
  planner_timeout: "模型调用超时",
  planner_provider_error: "模型调用失败",
};

function plannerLabel(result: DeepAuditPlannerResult | undefined) {
  if (!result) return "—";
  if (result.mode === "agent_llm") return "Agent 模型规划";
  const reason = result.fallback_reason;
  return reason ? `内置规则（${PLANNER_FALLBACK[reason] ?? reason}）` : "内置规则";
}

export function DeepAuditPanel({
  scanId,
  onFindingsChanged,
  destination,
  onAsset,
}: {
  scanId: number;
  onFindingsChanged?: () => void;
  destination?: GraphDestination;
  onAsset?: (target: GraphDestination) => void;
}) {
  const [open, setOpen] = useState(true);
  const [poll, setPoll] = useState(0);
  const [selectedRunId, setSelectedRunId] = useState<number | null>(destination?.runId ?? null);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);

  const runs = useAsyncData<{ runs: DeepAuditRun[] }>(
    () => (open ? api.deepAuditRuns(scanId) : Promise.resolve({ runs: [] })),
    [scanId, poll, open],
  );

  useEffect(() => {
    if (!runs.data || !open) return;
    const list = runs.data.runs;
    setSelectedRunId((current) =>
      current && list.some((row) => row.id === current) ? current : (list[0]?.id ?? null),
    );
  }, [runs.data, open]);

  const runList = runs.data?.runs ?? [];
  const selectedRun = runList.find((row) => row.id === selectedRunId);
  const active = runList.some(row => row.is_active);
  const previousActive = useRef(false);
  useEffect(() => {
    if (previousActive.current && !active && !runs.loading) onFindingsChanged?.();
    if (!runs.loading) previousActive.current = active;
  }, [active, runs.loading, onFindingsChanged]);

  useEffect(() => {
    if (!active || !open) return;
    const timer = window.setInterval(() => setPoll((value) => value + 1), 4000);
    return () => window.clearInterval(timer);
  }, [active, open]);

  const summary = useAsyncData<DeepAuditSummary | null>(
    () => (open && selectedRunId ? api.deepAuditSummary(selectedRunId) : Promise.resolve(null)),
    [selectedRunId, poll, open],
  );
  const data = summary.data?.run.id === selectedRunId ? summary.data : null;
  const budget = data?.budget_usage ?? {};
  const reload = () => setPoll((value) => value + 1);

  const handleRunAction = async (action: "cancel" | "resume") => {
    if (!selectedRunId) return;
    setBusy(action);
    setNotice(null);
    try {
      if (action === "cancel") {
        await api.deepAuditCancel(selectedRunId);
        setNotice({ tone: "info", text: "已请求协作式取消；已完成的事实与证据仍然保留。" });
      } else {
        await api.deepAuditResume(selectedRunId);
        setNotice({ tone: "info", text: "恢复请求已提交，请以最新运行状态为准。" });
      }
      reload();
    } catch (err) {
      setNotice({ tone: "error", text: `${action === "cancel" ? "取消" : "恢复"}失败：${errText(err)}` });
    } finally {
      setBusy(null);
    }
  };

  return (
    <SectionCard
      title="AI 审计工作台"
      description="选择运行编号，查看当时生效的配置、任务、证据和复核意见。"
      actions={
        <div className="flex items-center gap-2">
          <button type="button" className="btn-action" onClick={reload} disabled={!open}>
            <RefreshCw className="mr-1 inline h-3 w-3" />刷新
          </button>
          <button type="button" className="btn-action" onClick={() => setOpen((value) => !value)}>
            {open ? "收起" : "展开"}
          </button>
        </div>
      }
    >
      {!open ? (
        <InlineMessage tone="info">面板已收起；已完成的 AI 审计运行与证据均保留在数据库中。</InlineMessage>
      ) : (
        <div className="space-y-4">
          {notice && <InlineMessage tone={notice.tone}>{notice.text}</InlineMessage>}
          {runs.error && <InlineMessage tone="error">读取运行列表失败：{runs.error}</InlineMessage>}
          {summary.error && <InlineMessage tone="error">读取审计摘要失败：{summary.error}</InlineMessage>}

          {runList.length > 0 && <div className="flex flex-wrap gap-2 items-center">
            <select className="input !w-auto max-w-full" aria-label="选择运行记录" disabled={!!busy}
              value={selectedRunId??""} onChange={e=>{setSelectedRunId(Number(e.target.value));setNotice(null);}}>
              {runList.map(run=><option key={run.id} value={run.id}>#{run.id} · {readable(data?.run.id===run.id ? runLabel(data) : !run.is_active && ACTIVE_RUN_STATES.includes(run.status) ? "interrupted" : run.status)} · {formatDateTime(run.created_at)}</option>)}
            </select>
            {selectedRun?.is_active ? <button type="button" disabled={!!busy} className="btn-action" onClick={()=>void handleRunAction("cancel")}>
              <Ban className="mr-1 inline h-3 w-3"/>取消运行</button> :
              selectedRun && selectedRun.status!=="completed" && <button type="button" disabled={!!busy || active || !data || !!data.resume_blocker} title={data?.resume_blocker??undefined} className="btn-action" onClick={()=>void handleRunAction("resume")}>恢复中断运行</button>}
          </div>}
          {!selectedRunId && !runs.loading && !runs.error && <InlineMessage tone="info">暂无记录。请在扫描详情顶部选择「AI 审计」。</InlineMessage>}
          {summary.loading && !data && <MonoMeta>正在加载运行记录…</MonoMeta>}
          {data && <AuditWorkspace key={data.run.id} data={data} poll={poll} changed={()=>{reload();onFindingsChanged?.();}}
            destination={destination?.runId===selectedRunId ? destination : undefined} onAsset={onAsset} configuration={
              <div className="grid mt-3 gap-x-8 break-all md:grid-cols-2">
                {data?.run.config_snapshot.audit_config && (() => {
                    const config = data.run.config_snapshot.audit_config;
                    return <>
                      <KeyValueRow label="触发方式">{config.trigger === "automatic" ? "扫描后自动执行" : "手动执行"}</KeyValueRow>
                      <KeyValueRow label="阵容">{config.team.name} {config.team.version ? "v" + config.team.version : ""} · {sourceName(config.sources.team_id)}</KeyValueRow>
                      <KeyValueRow label="审计方法">{data.run.config_snapshot.skills?.map(s => s.name+"@"+s.version).join("、") || "内置方法"} · {sourceName(config.sources.skills)}</KeyValueRow>
                      <KeyValueRow label="复核 / 摘要">{config.team.reviewer || "关闭"} / {config.team.reporter || "关闭"}</KeyValueRow>
                      <KeyValueRow label="目录范围">{config.settings.paths.join("、") || "全项目"}</KeyValueRow>
                    </>;
                  })()}
                {data?.run.config_snapshot.lineup && (
                  <>
                    <KeyValueRow label="规划方式">
                      {data.run.config_snapshot.skills?.length ? "按所选 Skill 安排任务" : (data.run.config_snapshot.lineup.planner?.slug ?? "内置") + " · " + plannerLabel(data.run.config_snapshot.planner_result)}
                    </KeyValueRow>
                    <KeyValueRow label="执行角色">
                      {data.run.config_snapshot.lineup.workers.map(worker => (data.run.config_snapshot.bindings?.[worker.slug] || worker.slug) + " / " + worker.model_override).join("、")}
                    </KeyValueRow>
                  </>
                )}
                <KeyValueRow label="当前任务">
                  {data?.current_task ? (
                    <span className="text-xs">
                      <StatusPill tone="accent">{data.current_task.task_type}</StatusPill>{" "}
                      {short(data.current_task.goal.split("\n")[0] || "", 90)}
                    </span>
                  ) : (
                    <MonoMeta>无运行中任务</MonoMeta>
                  )}
                </KeyValueRow>
                <KeyValueRow label="代码版本"><MonoMeta>{data?.run.repository_revision || "—"}</MonoMeta></KeyValueRow>
                <KeyValueRow label="LLM 轮次 / 工具调用">
                  <MonoMeta>{num(budget.llm_rounds)} / {num(budget.tool_calls)}</MonoMeta>
                </KeyValueRow>
                <KeyValueRow label="Token 明细">
                  <MonoMeta>
                    prompt {num(budget.prompt_tokens)} · completion {num(budget.completion_tokens)} ·
                    估算 {num(budget.estimated_tokens)}
                  </MonoMeta>
                </KeyValueRow>
                <KeyValueRow label="预算触发维度">
                  <MonoMeta>{budget.exhausted_dimension || "未触发"}</MonoMeta>
                </KeyValueRow>
              </div>

            }/>}
        </div>
      )}
    </SectionCard>
  );
}

export function DeepAuditTrace({ scanId }: { scanId: number }) {
  const [poll, setPoll] = useState(0);
  const runs = useAsyncData<{ runs: DeepAuditRun[] }>(() => api.deepAuditRuns(scanId), [scanId, poll]);
  const runList = runs.data?.runs ?? [];
  const latestId = runList[0]?.id ?? null;
  const active = runList.some((row) => row.is_active || ACTIVE_RUN_STATES.includes(row.status));

  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setPoll((value) => value + 1), 5000);
    return () => window.clearInterval(timer);
  }, [active]);

  const summary = useAsyncData<DeepAuditSummary | null>(
    () => (latestId ? api.deepAuditSummary(latestId) : Promise.resolve(null)),
    [latestId, poll],
  );
  const events = useAsyncData<{ events: DeepAuditEvent[]; count: number }>(
    () => (latestId ? api.deepAuditEvents(latestId, 8) : Promise.resolve({ events: [], count: 0 })),
    [latestId, poll],
  );

  if (!runs.loading && runList.length === 0) {
    return (
      <div className="rounded-lg border border-surface-border bg-[var(--bg-muted)] px-3 py-2 text-xs text-[var(--text-muted)]">
        尚无记录，可在扫描详情中启动 AI 审计。
      </div>
    );
  }

  const data = summary.data;
  const budget = data?.budget_usage ?? {};
  return (
    <div className="rounded-lg border border-surface-border bg-[var(--bg-muted)] px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <Wrench className="h-3.5 w-3.5 text-cyan-500" />
        <span className="font-medium">AI 审计执行轨迹</span>
        {latestId && <MonoMeta>运行 #{latestId}</MonoMeta>}
        {data && <StatusPill tone={runTone(data.run.status)}>{readable(runLabel(data))}</StatusPill>}
        {data?.current_agent && <MonoMeta>Agent: {data.current_agent}</MonoMeta>}
        {data?.current_task && <MonoMeta>当前任务: {data.current_task.task_type}</MonoMeta>}
        <MonoMeta>
          {num(budget.total_tokens)} tokens · {num(budget.elapsed_seconds).toFixed(1)}s ·{" "}
          {num(budget.tool_calls)} 次工具调用
        </MonoMeta>
        <button type="button" className="btn-action ml-auto" onClick={() => setPoll((value) => value + 1)}>
          刷新轨迹
        </button>
      </div>
      {(events.data?.events ?? []).length > 0 && (
        <div className="mt-2 max-h-28 space-y-1 overflow-y-auto pr-1">
          {(events.data?.events ?? []).map((event) => {
            const payload = event.payload as Record<string, unknown>;
            return (
              <p key={event.id} className="truncate font-mono text-[11px] text-[var(--text-muted)]" title={payloadPreview(payload)}>
                · {EVENT_LABELS[String(payload?.type ?? event.event_type)] ?? String(payload?.type ?? event.event_type)}
                {payload?.tool ? ` [${String(payload.tool)}]` : ""} — {payloadPreview(payload)}
              </p>
            );
          })}
        </div>
      )}
    </div>
  );
}
