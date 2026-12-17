import { AuditBudgetSummary } from "./AuditBudgetSummary";
import { useState, type FormEvent } from "react";
import { api, type AuditFees, type DeepAuditBudgetSettings as Budget } from "../api";
import { useAsyncData } from "../shared/hooks/useAsyncData";
import { ErrorState, LoadingState } from "../shared/ui";
import { InlineMessage } from "../shared/ui/forms";

const FIELDS = [
  { key: "max_llm_rounds", label: "全局轮次上限", min: 1 },
  { key: "max_tool_calls", label: "最大工具调用次数", min: 1 },
  { key: "max_total_tokens", label: "最大总 Token", min: 256 },
] as const;

export function DeepAuditBudgetSettings({ onSaved }: { onSaved?: () => void }) {
  const budget = useAsyncData(api.getDeepAuditBudget);
  if (budget.loading) return <LoadingState label="正在读取执行预算…" />;
  if (budget.error || !budget.data) {
    return <ErrorState message={budget.error ?? "无法读取执行预算"} onRetry={budget.reload} />;
  }
  return <BudgetForm initial={budget.data} onSaved={onSaved} />;
}

function BudgetForm({ initial, onSaved }: { initial: Budget; onSaved?: () => void }) {
  const [mode, setMode] = useState<AuditFees["mode"]>(initial.fees?.mode ?? "unlimited");
  const rates = initial.fees?.mode === "notify" ? initial.fees : undefined;
  const [form, setForm] = useState(initial);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ tone: "success" | "error"; text: string } | null>(null);

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (saving) return;
    setNotice(null);
    if (FIELDS.some(({ key, min }) => !Number.isSafeInteger(form[key]) || form[key] < min)) {
      setNotice({ tone: "error", text: "请输入符合最小值要求的整数。" });
      return;
    }
    const values = new FormData(event.currentTarget);
    const fees: AuditFees = mode === "unlimited" ? { mode } : {
      mode,
      threshold_cny: Number(values.get("threshold_cny")),
      input_per_million: Number(values.get("input_per_million")),
      output_per_million: Number(values.get("output_per_million")),
    };
    if (fees.mode === "notify" && !fees.input_per_million && !fees.output_per_million) {
      setNotice({ tone: "error", text: "请至少填写一项大于 0 的单价。" });
      return;
    }
    setSaving(true);
    try {
      setForm(await api.updateDeepAuditBudget({ ...form, fees }));
      setNotice({ tone: "success", text: "预算已保存，新启动的 AI 审计将使用此设置。" });
      onSaved?.();
    } catch (error) {
      setNotice({ tone: "error", text: `保存失败：${String(error)}` });
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onChange={() => setNotice(null)} onSubmit={(event) => void save(event)} className="max-w-2xl space-y-5">
      <fieldset disabled={saving} className="space-y-3 text-sm">
        <legend className="font-medium">费用模式</legend>
        <div className="flex gap-6">
          {(["unlimited", "notify"] as const).map(value => (
            <label key={value} className="flex items-center gap-2">
              <input type="radio" name="mode" checked={mode === value} onChange={() => setMode(value)} />
              {value === "unlimited" ? "不限费用" : "费用提醒"}
            </label>
          ))}
        </div>
        <p className="text-xs leading-5 text-[var(--text-secondary)]">
          平台不按金额停止运行。供应商仍会计费，以下执行上限和超时限制继续生效。
        </p>
        <fieldset hidden={mode !== "notify"} disabled={mode !== "notify"}>
          <div className="grid gap-4 sm:grid-cols-3">
            {([["threshold_cny", "每次提醒金额（元）"], ["input_per_million", "输入单价"], ["output_per_million", "输出单价"]] as const).map(([key, label]) => (
              <label key={key}>{label}
                <input name={key} className="input mt-2 w-full" type="number" required step="any"
                  min={key === "threshold_cny" ? 0.000001 : 0} max={1e12} defaultValue={rates?.[key]} />
              </label>
            ))}
          </div>
          <p className="mt-2 text-xs leading-5 text-[var(--text-secondary)]">
            所有模型统一按元 / 百万 Token 估算。单次运行达到提醒金额后，在审计概览提示。实际费用以供应商账单为准。
          </p>
        </fieldset>
      </fieldset>
      <h3 className="text-sm font-medium">每次 AI 审计的执行预算</h3>
      {form.default_rounds != null && <div className="space-y-2">
        <label className="block text-sm">默认模型轮次（3–80）
          <input type="number" className="input mt-2 w-full" min={3} max={80} required disabled={saving}
            value={form.default_rounds || ""}
            onChange={e => setForm({...form, default_rounds: Number(e.target.value)})}/>
        </label>
        {form.default_rounds >= 3 && form.default_rounds <= 80 && form.max_llm_rounds > 0 &&
          <div className="rounded-lg bg-[var(--hover-overlay)] p-3">
            <AuditBudgetSummary settings shared rounds={Math.min(form.default_rounds, form.max_llm_rounds)}
              tokens={form.max_total_tokens || undefined}
              config={{round_budget:{requested:form.default_rounds, ceiling:form.max_llm_rounds}}}/>
          </div>}
        <p className="text-xs leading-5 text-[var(--text-secondary)]">
          优先使用扫描配置，其次是项目默认，最后是这里的默认轮次。所有配置均受全局轮次上限约束。
        </p>
      </div>}
      <details open={form.default_rounds == null || form.default_rounds > form.max_llm_rounds} className="space-y-3">
      <summary className="cursor-pointer text-sm font-medium">全局上限 · {form.max_llm_rounds} 轮 · {form.max_tool_calls} 次工具调用 · {form.max_total_tokens.toLocaleString()} Token</summary>
      <p className="text-sm text-[var(--text-secondary)]">
        这些上限由整次运行中的任务共享。选择自定义 Agent 时，其配置可能进一步收紧预算。
      </p>
      <div className="grid gap-4 sm:grid-cols-3">
        {FIELDS.map(({ key, label, min }) => (
          <label key={key} className="block text-sm">
            {label}
            <input
              className="input mt-2 w-full"
              type="number"
              min={min}
              step={1}
              required
              disabled={saving}
              value={form[key] || ""}
              onChange={(event) => setForm((current) => ({ ...current, [key]: Number(event.target.value) }))}
            />
          </label>
        ))}
      </div>
      </details>
      <p className="text-xs text-[var(--text-secondary)]">恢复中断运行时仍使用该次运行原有的预算。</p>
      {notice && <InlineMessage tone={notice.tone}>{notice.text}</InlineMessage>}
      <button className="btn-primary" type="submit" disabled={saving}>
        {saving ? "保存中…" : "保存预算"}
      </button>
    </form>
  );
}
