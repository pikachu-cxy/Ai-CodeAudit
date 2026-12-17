import { AuditBudgetSummary } from "./AuditBudgetSummary";
import { useEffect, useState } from "react";
import { api, type AuditOptions, type AuditPreview, type AuditSettings, type AuditSkill, type AuditCheck } from "../api";
import { Modal } from "../shared/ui/forms";

type Props = {
  projectId?: number | null; scanId?: number; value: AuditOptions;
  change: (o: AuditOptions) => void; ready: (value: boolean) => void;
  projectDefaults?: boolean; checked?: (result?: AuditCheck) => void;
};

export const sourceName = (s?: string) => ({project: "项目", system: "系统", scan: "本次扫描"}[s || ""] || "默认");
const message = (e: unknown) => e instanceof Error ? e.message : String(e);
const muted = "text-xs leading-5 text-[var(--text-muted)]";
const chip = (active: boolean) => "filter-chip " + (active ? "filter-chip-active" : "");
const budgets = {quick: {rounds: 6, seconds: 300, max_tasks: 3}, standard: {rounds: 30, seconds: 900, max_tasks: 6}};
const keys = ["rounds", "seconds", "max_tasks"] as const;
const limits = {rounds: [3,80], seconds: [30,3600], max_tasks: [1,50]};
const labels = {rounds:"总轮次", seconds:"时间（秒）", max_tasks:"任务数"};

function budgetMode(v: AuditOptions) {
  if (keys.every(k => v[k] === undefined)) return "default";
  if (keys.every(k => v[k] === budgets.quick[k])) return "quick";
  if (keys.every(k => v[k] === budgets.standard[k])) return "standard";
  return "custom";
}

function BudgetSummary({result}: {result: AuditCheck}) {
  const b = result.limits;
  const restricted = result.roles.filter(r => r.rounds < b.rounds || r.tokens < b.tokens);
  return <div className="rounded-lg bg-[var(--hover-overlay)] px-3 py-2 text-xs leading-5">
    <AuditBudgetSummary config={result} rounds={b.rounds} tokens={b.tokens} shared={b.max_tasks>1}/>
    <div>运行总量 · {b.seconds} 秒 · {b.max_tasks} 个任务 · {b.tokens.toLocaleString()} Token</div>
    {result.fee_mode && <div>费用模式 · {result.fee_mode === "notify" ? "费用提醒（不自动停止）" : "不限费用（执行上限仍生效）"}</div>}
    {restricted.map(r => <div key={r.name}>{r.name} 单独限制为 {r.rounds} 轮、{r.tokens.toLocaleString()} Token</div>)}
  </div>;
}

export function AuditFields({projectId, scanId, value, change, ready, checked, projectDefaults}: Props) {
  const [info, setInfo] = useState<AuditSettings>();
  const [methods, setMethods] = useState<AuditSkill[]>([]);
  const [error, setError] = useState("");
  const [reload, setReload] = useState(0);
  const [result, setResult] = useState<AuditCheck>();
  const [custom, setCustom] = useState(false);
  const [showMethods, setShowMethods] = useState(false);
  useEffect(() => {
    let live = true;
    setError(""); setInfo(undefined); ready(false);
    void Promise.all([api.auditSettings(projectId, scanId), api.listAuditSkills()]).then(([data, rows]) => {
      if (!live) return;
      change((projectDefaults ? data.layers.project : data.layers.scan) ?? {});
      setMethods(rows.filter(s => s.enabled)); setInfo(data);
    }).catch(e => { if (live) setError(message(e)); });
    return () => { live = false; };
  }, [projectId, scanId, projectDefaults, reload]);

  useEffect(() => {
    if (!info) return;
    let live = true;
    ready(false); checked?.(undefined); setResult(undefined); setError("");
    if (showMethods && !(value.skills ?? (projectDefaults ? info.system : info.inherited).skills).length) {
      setError("请选择至少一个 Skill，或切回内置方法。"); return;
    }
    const invalid = keys.find(k => value[k] != null && (!Number.isInteger(value[k]) ||
      value[k]! < limits[k][0] || value[k]! > limits[k][1]));
    if (invalid) { setError(labels[invalid] + "应为 " + limits[invalid].join("–") + " 的整数"); return; }
    if (value.paths?.length && !value.paths.some(p => p.trim())) {
      setError("请填写至少一个相对目录，或选择全项目。"); return;
    }
    const id = window.setTimeout(() => {
      void api.checkAudit(value, projectDefaults ? undefined : projectId).then(data => {
        if (!live) return;
        setResult(data); ready(true); checked?.(data);
      }).catch(e => { if (live) setError(message(e)); });
    }, 180);
    return () => { live = false; window.clearTimeout(id); };
  }, [info, value, projectId, projectDefaults, showMethods]);
  if (!info) return <div className="text-sm">{error ? <>{error} <button type="button" className="btn-action" onClick={() => setReload(n => n+1)}>重试</button></> : "读取审计配置中…"}</div>;
  if (projectDefaults && !info.can_edit_project) return <p className={muted}>项目默认配置由管理员维护。</p>;
  const inherited = projectDefaults ? info.system : info.inherited;
  const effective = {...inherited, ...value};
  const refs = effective.skills;
  const useSkills = showMethods || !!refs.length;
  const team = info.teams.find(t => t.id === effective.team_id);
  const mode = custom ? "custom" : budgetMode(value);
  const source = (key: keyof AuditOptions) => value[key] !== undefined ? (projectDefaults ? "本项目" : "本次扫描")
    : (projectDefaults ? "系统" : sourceName(info.inherited_sources[key])) + "默认";
  function patch(next: AuditOptions) {
    ready(false); checked?.(undefined);
    const merged = {...value, ...next};
    for (const key of Object.keys(merged) as (keyof AuditOptions)[]) if (merged[key] === undefined) delete merged[key];
    change(merged);
  }
  function reset() {
    setShowMethods(false); setCustom(false); ready(false); change({});
  }
  return <section className="space-y-4 text-sm min-w-0">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <strong>审计方法</strong>
      <button type="button" className="btn-ghost text-xs" onClick={reset}>{projectDefaults ? "恢复系统默认" : "恢复全部默认"}</button>
    </div>
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" aria-pressed={!useSkills} className={chip(!useSkills)}
          onClick={()=>{setShowMethods(false); patch({skills:[]});}}>内置方法</button>
        <button type="button" aria-pressed={useSkills} className={chip(useSkills)}
          onClick={()=>{if(!useSkills) {setShowMethods(true); patch({skills:[]});}}}>选用 Skill{refs.length ? " · " + refs.length : ""}</button>
        <span className={muted}>{source("skills")}</span>
      </div>
      {useSkills && <div className="rounded-lg border border-surface-border p-2">
        {!methods.length && <p className={muted}>请先在方法管理中安装并启用 Skill。</p>}
        <div className="max-h-40 overflow-auto">
          {refs.filter(r=>!methods.some(m=>m.id===r.id && m.version===r.version)).map(r=>
            <div key={r.id} className="flex items-center justify-between gap-2 text-xs">
              {r.id} · {r.version} 已不可用
              <button type="button" className="btn-action" onClick={()=>patch({skills:refs.filter(item=>item.id!==r.id)})}>移除</button>
            </div>)}
          {methods.map(m => {
            const active = refs.some(r=>r.id===m.id && r.version===m.version);
            return <label key={m.id+"@"+m.version} className="flex items-center gap-2 p-2 rounded-md hover:bg-[var(--hover-overlay)]">
              <input type="checkbox" checked={active} disabled={refs.length>=6 && !refs.some(r=>r.id===m.id)}
                onChange={e=>{
                  const next = refs.filter(r=>r.id!==m.id);
                  if(e.target.checked) next.push({id:m.id, version:m.version});
                  setShowMethods(true); patch({skills:next});
                }}/>
              <span className="break-all">{m.name}</span><span className={muted}>{m.version}</span>
            </label>;
          })}
        </div>
        <p className={muted}>{refs.length ? "每个 Skill 一个任务，按勾选顺序分配。已选 " + refs.map(r=>r.id).join("、") : "最多可选 6 个方法，同一方法只能选一个版本。"}</p>
      </div>}
    </div>
    <div className="space-y-2 border-t border-surface-border pt-3">
      <div className="flex items-center justify-between gap-2"><strong>执行团队</strong><span className={muted}>{source("team_id")}</span></div>
      {info.teams.length || effective.team_id ? <select className="input w-full" aria-label="执行团队" value={effective.team_id}
        onChange={e=>patch({team_id:e.target.value})}>
        <option value="">内置团队</option>
        {!team && effective.team_id && <option disabled value={effective.team_id}>已失效的团队</option>}
        {info.teams.map(t=><option key={t.id} value={t.id}>{t.name} v{t.version}</option>)}
      </select> : <p className={muted}>内置团队 · 可在 Agent 管理中发布其他团队</p>}
      <div className="grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
        {[
          ["规划", refs.length ? "按 Skill 分配" : team?.planner || "内置规划"],
          ["执行", team?.workers.join("、") || "内置执行"],
          ["复核", team?.reviewer || "未启用"],
          ["摘要", team?.reporter || "未启用"],
        ].map(([label,name])=><div key={label} className="min-w-0 rounded-lg border border-surface-border px-3 py-2">
          <div className={muted}>{label}</div><div className="break-all font-medium">{name}</div>
        </div>)}
      </div>
      {!!refs.length && !!team?.planner && <p className={muted}>本次由 Skill 定义任务，跳过 {team.planner}。</p>}
      {(team?.reviewer || team?.reporter) && <p className={muted}>有已关联证据时才执行复核或摘要。</p>}
    </div>
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2"><strong className="mr-2">审计范围</strong>
        <button type="button" className={chip(!effective.paths.length)} onClick={()=>patch({paths:[]})}>全项目</button>
        <button type="button" className={chip(!!effective.paths.length)} onClick={()=>patch({paths:effective.paths.length ? effective.paths : [""]})}>指定目录</button>
        <span className={muted}>{source("paths")}</span>
      </div>
      {!!effective.paths.length && <textarea aria-label="指定目录" rows={2} className="input w-full" placeholder="每行一个项目相对目录，例如 src"
        value={effective.paths.join("\n")} onChange={e=>patch({paths:e.target.value.split("\n")})}/>}
    </div>
    <div className="space-y-2">
      <div className="flex flex-wrap items-center gap-2"><strong className="mr-2">执行预算</strong>
        {(["default","quick","standard","custom"] as const).map(k=><button type="button" key={k}
          className={chip(mode===k)} aria-pressed={mode===k} onClick={()=>{
            setCustom(k==="custom");
            if(k!=="custom") patch(k==="default" ? {rounds:undefined,seconds:undefined,max_tasks:undefined} : budgets[k]);
          }}>{{default:"跟随默认",quick:"快速",standard:"标准",custom:"自定义"}[k]}</button>)}
      </div>
      {mode==="custom" && <div className="grid grid-cols-3 gap-2">{keys.map(k=><label key={k} className={muted}>{labels[k]}
        <input type="number" className="input w-full mt-1" min={limits[k][0]} max={limits[k][1]} placeholder={String(inherited[k])}
          value={value[k] ?? ""} onChange={e=>patch({[k]:e.target.value ? Number(e.target.value) : undefined})}/>
      </label>)}</div>}
      {result && <BudgetSummary result={result}/>}
      {result && keys.some(k=>effective[k]>result.limits[k]) && <p className={muted}>已按系统上限调低预算，以上为本次实际可用额度。</p>}
    </div>
    <label className="flex items-center gap-2">
      <input type="checkbox" checked={effective.auto} onChange={e=>patch({auto:e.target.checked})}/>
      静态扫描完成后自动执行 <span className={muted}>{source("auto")}</span>
    </label>
    <details className="text-xs">
      <summary className="cursor-pointer">高级设置 · 默认值与版本</summary>
      <div className="mt-2 space-y-2">
        {!!refs.length && <label>Skill 风格 <select className="input" value={value.profile ?? ""} onChange={e=>patch({profile:(e.target.value || undefined) as AuditOptions["profile"]})}>
          <option value="">默认 · {{stable:"严谨",balanced:"均衡",broad:"扩展"}[inherited.profile]}</option>
          <option value="stable">严谨</option><option value="balanced">均衡</option><option value="broad">扩展</option>
        </select></label>}
        <p className={muted}>跟随默认的选项会随上级设置更新。已开始的运行保留原配置。</p>
        {(["skills","team_id","paths","auto"] as const).map(k=><button key={k} type="button" className="btn-action mr-1"
          onClick={()=>{if(k==="skills") setShowMethods(false); patch({[k]:value[k]===undefined ? effective[k] : undefined});}}>
          {value[k]===undefined ? "固定当前" : "恢复默认"}{{skills:"方法",team_id:"团队",paths:"范围",auto:"自动执行"}[k]}
        </button>)}
      </div>
    </details>
    {!info.configured && <p role="alert" className="text-xs text-[var(--text-warning)]">尚未配置模型，可先保存配置。自动执行将跳过。</p>}
    {error && <p role="alert" className="text-sm text-[var(--text-warning)]">{error}</p>}
  </section>;
}

export function AuditDialog({scanId, projectId, close, started}: {
  scanId: number; projectId?: number | null; close: () => void; started: (id:number) => void;
}) {
  const [value, change] = useState<AuditOptions>({});
  const [ready, setReady] = useState(false);
  const [check, setCheck] = useState<AuditCheck>();
  const [busy, setBusy] = useState(false);
  const [plan, setPlan] = useState<AuditPreview>();
  const [notice, setNotice] = useState("");
  const [remember, setRemember] = useState(false);
  const act = async (what: "save" | "preview" | "start") => {
    if(!ready || !check) return;
    setBusy(true); setNotice("");
    let saved = false;
    try {
      if (what === "preview") {
        const preview = await api.previewAudit(scanId, value);
        if(preview.config.revision !== check.revision) throw new Error("配置已变化，请重新打开弹窗确认。");
        setPlan(preview);
        return;
      }
      if (what === "save" || remember) {
        await api.saveAuditOptions(scanId, value); saved = true;
        setNotice("已保存本次扫描配置");
      }
      if (what === "start") {
        const run = await api.startAudit(scanId, value, plan?.plan_id, check.revision);
        started(run.run_id);
      }
    } catch(e) { setNotice((saved ? "配置已保存，启动失败。" : "") + message(e)); setPlan(undefined); }
    finally { setBusy(false); }
  };
  const disabled = busy || !ready || !check;
  return <Modal title="AI 审计" description="选择本次审计的方法和团队。手动启动立即执行，自动执行设置在保存后生效。"
    onClose={()=>{if(!busy) close();}} footer={<div className="w-full space-y-2">
      {notice && <p role="status" className="text-xs break-words">{notice}</p>}
      <div className="flex flex-wrap items-center gap-2">
        <label className="mr-auto flex items-center gap-2 text-xs">
          <input type="checkbox" disabled={busy} checked={remember} onChange={e=>setRemember(e.target.checked)}/>启动时保存到本次扫描
        </label>
        <button type="button" disabled={disabled} className="btn-ghost" onClick={()=>void act("save")}>仅保存</button>
        <button type="button" disabled={disabled || !check?.configured} className="btn-action" onClick={()=>void act("preview")}>预览计划</button>
        <button type="button" disabled={disabled || !check?.configured} className="btn-primary" onClick={()=>void act("start")}>{busy ? "处理中…" : plan ? "执行计划" : "开始审计"}</button>
      </div>
    </div>}>
    <fieldset disabled={busy} className="min-w-0">
      {plan && <div ref={el=>el?.scrollIntoView({block:"nearest"})} className="mb-4 rounded-lg border border-surface-border p-3 space-y-1 text-xs">
        <strong>执行计划 · {plan.tasks.length} 项</strong>
        {plan.planner_result?.fallback_reason && <p>已改用内置规划 · {plan.planner_result.fallback_reason}</p>}
        <ol className="max-h-40 overflow-auto">{plan.tasks.map((t,i)=><li key={i} className="break-words">{i+1}. {t.agent_id === "deep-audit-worker" || /^skill-\d+$/.test(t.agent_id) ? "内置执行" : t.agent_id} · {t.goal.split("\n")[0]}</li>)}</ol>
      </div>}
      <AuditFields scanId={scanId} projectId={projectId} value={value} change={v=>{change(v);setPlan(undefined);setNotice("");}} ready={setReady} checked={setCheck}/>
    </fieldset>
  </Modal>;
}

export function ProjectAuditDefaults({projectId}: {projectId:number}) {
  const [options, setOptions] = useState<AuditOptions>({});
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const save = async () => {
    setBusy(true);
    try {
      await api.auditDefaults(options, projectId);
      setNotice("项目默认配置已保存。");
    } catch(e) { setNotice(message(e)); }
    finally { setBusy(false); }
  };
  return <details className="border-y border-surface-border py-3">
    <summary className="cursor-pointer text-sm font-medium">AI 审计默认配置</summary>
    <p className={muted}>单独保存，影响本项目所有跟随默认值的扫描。已启动的运行不受影响。</p>
    <fieldset className="mt-3 space-y-3 min-w-0" disabled={busy}>
      <AuditFields projectId={projectId} projectDefaults value={options} change={o=>{setOptions(o);setNotice("");}} ready={setReady}/>
      <button type="button" disabled={!ready} className="btn-action" onClick={()=>void save()}>保存项目审计默认值</button>
      {notice && <p role="status" className="text-xs">{notice}</p>}
    </fieldset>
  </details>;
}
