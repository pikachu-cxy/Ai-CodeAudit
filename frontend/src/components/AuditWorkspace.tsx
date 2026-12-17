import { ReviewerResult } from "./ReviewerResult";
import { useEffect, useMemo, useState, useRef, type ReactNode } from "react";
import { AuditBudgetSummary, stopReason, taskSummary } from "./AuditBudgetSummary";
import { createPortal } from "react-dom";
import { ArrowRight, ChevronRight, FileCode2, X, AlertCircle, ListChecks, Files, ClipboardCheck, ShieldCheck } from "lucide-react";
import { api, type DeepAuditFact as Fact, type DeepAuditTaskState as Task, type DeepAuditSummary as Summary, type DeepAuditEvent as EventRow } from "../api";
import { useAsyncData } from "../shared/hooks/useAsyncData";
import { formatDateTime } from "../shared/format";
import { StatusPill } from "../shared/ui";
import { InlineMessage } from "../shared/ui/forms";
import { AdvisoryPanel, coverageLabel } from "./AuditOutcome";
import { AuditGraphPanel, type GraphDestination } from "./DeepAuditGraphs";
import { CodeViewer } from "./CodeViewer";

const tabs = ["审计概览","证据关系图","调查任务","漏洞复核","执行日志"] as const;
type Tab = typeof tabs[number];
const muted = "text-xs leading-5 text-[var(--text-muted)]";
const card = "rounded-xl border border-surface-border bg-[var(--bg-panel)] p-4";
const chip = (active:boolean) => active ? "filter-chip filter-chip-active" : "filter-chip";
const labels: Record<string,string> = {
  pending:"等待执行", planning:"规划中", running:"执行中", completed:"已完成", failed:"执行失败",
  limited:"保护中止", invalid_output:"模型输出无效", fallback_verified:"规则已取证",
  partial:"部分完成", skipped:"已跳过", interrupted:"已中断", cancelled:"已停止", budget_exhausted:"预算中止", no_model:"未调用模型",
  unreviewed:"待复核", confirmed:"已确认", false_positive:"误报", fixed:"已修复", missing:"未关联结果",
  code_fact:"代码事实", vuln_hypothesis:"待验证假设", candidate_finding:"候选发现",
  authz:"权限检查", injection:"数据流检查", business_logic:"业务逻辑", skill:"Skill 任务",
  critical:"严重",high:"高危",medium:"中危",low:"低危",info:"提示",
  total_tokens:"Token",llm_rounds:"模型轮次",tool_calls:"工具调用",seconds:"执行时间",
};
export const readable = (s:string) => labels[s.toLowerCase()] || s;
function state(t:Task) {
  if (t.status==="failed" && ["duplicate_call","no_progress","tool_failures","history_limit"].includes(t.coverage)) return "limited";
  if (t.status==="failed" && (t.coverage==="fallback_verified" || t.coverage==="invalid_output")) return t.coverage;
  if (t.coverage==="budget_exhausted" || (t.status==="failed" && /预算(耗尽|不足)/.test(t.result_summary||""))) {
    return t.budget_usage?.llm_rounds===0 ? "no_model" : "budget_exhausted";
  }
  return t.status;
}
export function runLabel(data:Summary) {
  if(data.run.is_active===false && ["pending","planning","running"].includes(data.run.status)) return "interrupted";
  const unfinished=data.tasks.filter(t=>!["completed","skipped"].includes(t.status));
  if(data.run.status==="failed" && (data.budget_usage.exhausted_dimension ||
    (unfinished.length && unfinished.every(t=>["budget_exhausted","no_model"].includes(state(t)))))) return "budget_exhausted";
  return data.run.status;
}

function Badge({status}:{status:string}) {
  return <StatusPill tone={["completed","confirmed"].includes(status) ? "success" : ["failed","invalid_output"].includes(status) ? "danger" :
    ["partial","limited","fallback_verified","budget_exhausted","unreviewed","interrupted"].includes(status) ? "warning" : status==="running" ? "accent" : "muted"}>{readable(status)}</StatusPill>;
}
const seconds = (n?:number) => n == null ? "—" : n>=60 ? Math.floor(n/60)+" 分 "+Math.floor(n%60)+" 秒" : n.toFixed(1)+" 秒";
const duration = (t:Task) => t.started_at && t.finished_at ? seconds(Math.max(0,Date.parse(t.finished_at)-Date.parse(t.started_at))/1000) : "—";
const title = (t:Task) => t.goal.split("\n")[0].replace(/^【[^】]+】\s*目标[：:]\s*/,"") || readable(t.task_type);
const actor = (d:Summary, id:string) => {
  const slug = d.run.config_snapshot.bindings?.[id] || id;
  return slug==="deep-audit-worker" || /^skill-\d+$/.test(slug) ? "内置执行" : slug;
};
const isLog = (f:Fact) => f.fact_type==="code_fact" && !f.evidence.length && f.source.startsWith("tool:");
const factTitle = (f:Fact) => f.source.startsWith("tool:") && f.fact_type==="code_fact" && f.evidence.length ?
  "读取 " + [...new Set(f.evidence.map(e=>e.file_path))].join("、") : f.summary;
const reviewKey = (f:Fact) => f.finding_id ? "finding:"+f.finding_id : "fact:"+f.id;
type Link = (id:string)=>void;

function Page<T>({items,render,empty="暂无记录"}:{items:T[];render:(item:T)=>ReactNode;empty?:string}) {
  const [page,setPage] = useState(0);
  const last = Math.max(0,Math.ceil(items.length/12)-1), current = Math.min(page,last);
  if (!items.length) return <p className={muted+" p-4 text-center"}>{empty}</p>;
  return <div className="divide-y divide-[var(--border-subtle)]">
    {items.slice(current*12,current*12+12).map(render)}
    {last>0 && <div className="flex justify-end items-center gap-2 pt-3 text-xs">
      <button className="btn-action" disabled={!current} onClick={()=>setPage(current-1)}>上一页</button>
      {current+1} / {last+1} · 共 {items.length} 条
      <button className="btn-action" disabled={current===last} onClick={()=>setPage(current+1)}>下一页</button>
    </div>}
  </div>;
}

function FeeSummary({data}: {data: Summary}) {
  const fees = data.run.config_snapshot.fees;
  if (!fees) return null;
  if (fees.mode === "unlimited") return <p className={muted}>不限费用 · 仍受轮次、Token、工具和时间限制</p>;
  const usage = data.budget_usage;
  const cost = ((usage.prompt_tokens ?? 0) * fees.input_per_million +
    (usage.completion_tokens ?? 0) * fees.output_per_million) / 1_000_000;
  const reached = cost >= fees.threshold_cny;
  return <p role="status" className={reached ? "text-sm font-medium text-amber-600" : muted}>
    {reached && "已达到提醒金额 · "}
    已知用量估算 ¥{cost.toLocaleString("zh-CN", {minimumFractionDigits: 2, maximumFractionDigits: 6})} · 提醒金额 ¥{fees.threshold_cny}
    {!!usage.estimated_tokens && " · 另有 " + usage.estimated_tokens.toLocaleString() + " 个估算 Token 未计入"}
    {" · 以供应商账单为准"}
  </p>;
}

function Meter({name,n,max}:{name:string;n:number;max?:number}) {
  const pct=max ? Math.min(100,n/max*100) : 0;
  return <div className="space-y-2">
    <div className="flex flex-wrap justify-between gap-1 text-xs"><span>{name}</span><span className="tabular-nums">{n.toLocaleString()} / {max?.toLocaleString() ?? "—"} {max ? " · "+(pct>0 && pct<1 ? "<1" : pct>=99 && pct<100 ? "99+" : Math.round(pct))+"%" : ""}</span></div>
    <div className="h-2 overflow-hidden rounded-full bg-slate-400/20"><div className={"h-full rounded-full "+(name==="Token 用量" && pct>=85 ? "bg-amber-500" : "bg-cyan-500")} style={{width:pct+"%"}}/></div>
  </div>;
}

function Source({run,id}:{run:number;id:number}) {
  const source = useAsyncData(()=>api.auditEvidenceSource(run,id),[run,id]);
  if(source.error) return <p role="alert">{source.error}</p>;
  const s=source.data;
  return s ? <CodeViewer content={s.content} windowStart={s.line_start} highlightStart={s.line_start} highlightEnd={s.line_end} fileLabel={s.file_path}/> : <p>读取源码中…</p>;
}
function Evidence({fact,link,file}:{fact:Fact;link:Link;file?:string}) {
  const [source,setSource]=useState<number>();
  return <article className="min-w-0 py-3 space-y-2 text-sm break-words">
    <div className="flex flex-wrap items-center gap-2">
      <StatusPill tone={fact.fact_type==="code_fact"?"accent":"warning"}>{readable(fact.fact_type)}</StatusPill>
      {fact.task_id && <span className={muted}>任务 #{fact.task_id}</span>}
      <button className="btn-ghost ml-auto text-xs" onClick={()=>link("fact:"+fact.id)}>查看关联</button>
    </div>
    {!file && <p>{factTitle(fact)}</p>}
    {fact.evidence.filter(e=>!file||e.file_path===file).map(e=><div key={e.id} className="space-y-1">
      <div className="flex flex-wrap gap-2 text-xs items-center"><FileCode2 size={14}/>
        <span className="break-all">{file ? "" : e.file_path+" · "}第 {e.line_start}–{e.line_end} 行</span>
        {e.evidence_type==="code_slice" && <button className="btn-action" onClick={()=>setSource(source===e.id?undefined:e.id)}>{source===e.id?"收起源码":"查看源码"}</button>}
      </div>
      {e.evidence_summary && <p className={muted}>{e.evidence_summary}</p>}
      {source===e.id && <Source run={fact.run_id} id={e.id}/>}
    </div>)}
    <details className={muted}><summary className="cursor-pointer">记录详情</summary>
      <p>#{fact.id} · {fact.source} · 记录置信度 {fact.confidence} · {formatDateTime(fact.created_at)}</p>
      {factTitle(fact)!==fact.summary && <p>{fact.summary}</p>}
      {fact.evidence.map(e=><p className="break-all" key={e.id}>版本 {e.repository_revision} · 摘要值 {e.content_hash}</p>)}
    </details>
  </article>;
}

function Drawer({close,children}:{close:()=>void;children:ReactNode}) {
  const ref=useRef<HTMLDialogElement>(null);
  useEffect(()=>{
    const node=ref.current!;
    const old=document.body.style.overflow;
    document.body.style.overflow="hidden"; node.showModal();
    return ()=>{node.close();document.body.style.overflow=old;};
  },[]);
  return createPortal(<dialog ref={ref} aria-label="任务详情" onCancel={close}
    className="m-0 ml-auto h-[100dvh] max-h-none w-full max-w-xl overflow-auto bg-surface text-[var(--text-primary)] shadow-xl backdrop:bg-slate-950/35"
    onClick={e=>{if(e.clientX<e.currentTarget.getBoundingClientRect().left)close();}}>
    <header className="sticky top-0 z-10 flex justify-between items-center bg-surface border-b border-surface-border p-4">
      <strong>任务详情</strong><button className="btn-ghost" aria-label="关闭详情" onClick={close}><X size={18}/></button>
    </header><div className="p-5 space-y-4 text-sm break-words">{children}</div>
  </dialog>,document.body);
}

function Tasks({data,facts,link,initial,logs}:{data:Summary;facts:Fact[];link:Link;initial:string;logs:(id:number)=>void}) {
  const [filter,setFilter]=useState(initial);
  const [search,setSearch]=useState("");
  const [id,setId]=useState<number>();
  const selected=data.tasks.find(t=>t.id===id);
  const options=[...new Set(data.tasks.map(state))];
  if(filter && !options.includes(filter)) options.push(filter);
  const rows=data.tasks.filter(t=>(!filter||state(t)===filter) && [t.goal,actor(data,t.agent_id),readable(t.task_type),String(t.id)].join(" ").toLowerCase().includes(search.toLowerCase()));
  const linked=facts.filter(f=>f.task_id===id);
  return <div className="space-y-3">
    <div className="flex gap-2 flex-wrap">
      <input className="input flex-1 min-w-0" aria-label="查找调查任务" placeholder="查找文件、任务或执行角色" value={search} onChange={e=>setSearch(e.target.value)}/>
      <select className="input !w-auto" aria-label="任务状态" value={filter} onChange={e=>setFilter(e.target.value)}>
        <option value="">全部状态 · {data.tasks.length}</option>{options.map(s=><option key={s} value={s}>{readable(s)} · {data.tasks.filter(t=>state(t)===s).length}</option>)}
      </select>
    </div>
    <div className="hidden md:grid grid-cols-[minmax(0,1fr)_minmax(6rem,0.4fr)_7rem_6rem_1rem] gap-2 text-xs text-[var(--text-muted)] px-2">
      <span>调查目标</span><span>执行角色</span><span>任务状态</span><span>耗时</span>
    </div>
    <Page items={rows} key={filter+search} empty="没有匹配的任务" render={t=>
      <button key={t.id} onClick={()=>setId(t.id)} className="grid w-full grid-cols-[minmax(0,1fr)_auto] md:grid-cols-[minmax(0,1fr)_minmax(6rem,0.4fr)_7rem_6rem_1rem] text-left items-center gap-2 py-3 px-2 hover:bg-[var(--hover-overlay)] text-sm">
        <span className="min-w-0"><span className="block truncate font-medium" title={title(t)}>{title(t)}</span><span className={muted}>#{t.id} · {t.budget_usage?.llm_rounds??"—"} 轮 · {t.budget_usage?.total_tokens?.toLocaleString()??"—"} Token · {readable(t.task_type)}{state(t)==="budget_exhausted"?"":" · "+coverageLabel(t.coverage)}</span>
          {t.status==="failed" && <span className="block text-xs text-amber-600">{stopReason(t)}
            {t.saved_code_count!=null && (t.saved_code_count ? " · 保留 "+t.saved_code_count+" 条代码证据" : " · 未保存代码证据")}</span>}</span>
        <span className="hidden md:block truncate">{actor(data,t.agent_id)}</span><span><Badge status={state(t)}/></span>
        <span className="hidden md:block text-xs">{duration(t)}</span><ChevronRight className="hidden md:block" size={14}/>
      </button>}/>
    {selected && <Drawer close={()=>setId(undefined)}>
      <Badge status={state(selected)}/><h3 className="font-medium whitespace-pre-line">{selected.goal}</h3>
      <p className={muted}>#{selected.id} · {actor(data,selected.agent_id)} · {duration(selected)} · {coverageLabel(selected.coverage)}</p>
      <p className="text-xs">用量 {selected.budget_usage?.llm_rounds??"—"} 轮 · {selected.budget_usage?.total_tokens?.toLocaleString()??"—"} Token</p>
      <p>{taskSummary(selected) || "尚无结果摘要"}</p>
      {selected.history_count!=null && <p className={muted}>复用历史记录 {selected.history_count} 条 · 本次保存代码证据 {selected.saved_code_count??"未知"} 条</p>}
      {selected.budget_usage?.progress_log?.length ? <details className={muted}>
        <summary className="cursor-pointer">Worker 进展记录（本次执行）</summary>
        <ol className="mt-2 list-decimal pl-5">{selected.budget_usage.progress_log.map((entry,i)=><li key={i}>{entry}</li>)}</ol>
      </details> : selected.coverage==="no_progress" && <p className={muted}>该任务没有保存逐轮判断依据。</p>}
      <div className="flex gap-2"><button className="btn-action" onClick={()=>link("task:"+selected.id)}>查看证据关系</button>
        <button className="btn-action" onClick={()=>logs(selected.id)}>查看任务日志</button></div>
      <details className={muted}><summary className="cursor-pointer">执行详情</summary>优先级 {selected.priority} · {formatDateTime(selected.started_at)} 至 {formatDateTime(selected.finished_at)}
        <pre className="whitespace-pre-wrap break-all">{JSON.stringify(selected.budget_usage,null,2)}</pre></details>
      <strong>关联记录 · {linked.length}</strong>
      <Page items={linked} render={f=><Evidence key={f.id} fact={f} link={link}/>}/>
    </Drawer>}
  </div>;
}
function Reviews({data,groups,focus,link,changed,initial}:{initial:string;data:Summary;groups:Fact[][];focus?:number;link:Link;changed:()=>void}) {
  const [filter,setFilter]=useState(initial);
  const [selected,setSelected]=useState(focus ? "finding:"+focus : "");
  const [busy,setBusy]=useState(false);
  const [note,setNote]=useState("");
  const [notice,setNotice]=useState("");
  const status=(f:Fact)=>f.review?.status || "missing";
  const rows=groups.filter(([f])=>!filter||status(f)===filter);
  const current=rows.find(([f])=>reviewKey(f)===selected) || rows[0];
  const fact=current?.[0];
  const key=fact && reviewKey(fact);
  useEffect(()=>{setNote("");},[key]);
  const update=async(next:"confirmed"|"false_positive"|"unreviewed")=>{
    if(!fact?.finding_id || !fact.review || busy) return;
    if(next==="false_positive" && !note.trim()){setNotice("请先填写误报原因。");return;}
    setBusy(true);setNotice("");
    try{
      if(next==="confirmed") await api.deepAuditConfirmFinding(data.run.id,fact.finding_id,note);
      else await api.reviewFinding(data.scan_id,fact.finding_id,{review_status:next,review_note:note,generate_poc:false});
      setNotice("已更新 #"+fact.finding_id+" · "+readable(next)); setNote(""); changed();
    }catch(e){setNotice(String(e));}finally{setBusy(false);}
  };
  return <div className="space-y-3">
    <div className="flex flex-wrap gap-2">{["","unreviewed","confirmed","false_positive","fixed","missing"].map(s=>{
      const n=groups.filter(([f])=>!s||status(f)===s).length;
      return (n||!s||s===filter)?<button key={s} disabled={busy} className={chip(s===filter)} onClick={()=>{setFilter(s);setSelected("");}}>{readable(s)||"全部"} {n}</button>:null;
    })}</div>
    {notice && <p className="text-sm" role="status">{notice}</p>}
    {!fact ? <p className={muted}>暂无匹配的发现。已记录的代码证据可在证据关系图中查看。</p> :
      <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <div className="min-w-0"><Page items={rows} key={filter} render={([f])=>
          <button disabled={busy} key={reviewKey(f)} onClick={()=>{setSelected(reviewKey(f));setNotice("");}}
            className={"p-3 w-full text-left space-y-1 rounded-lg text-sm "+(key===reviewKey(f)?"bg-cyan-500/10 ring-1 ring-inset ring-cyan-500/60":"hover:bg-[var(--hover-overlay)]")}>
            <span className="flex gap-2 items-center"><Badge status={status(f)}/>{f.review && readable(f.review.severity)}</span>
            <span className="block truncate">{f.summary}</span><span className={muted+" block truncate"}>{f.review?.file || f.evidence[0]?.file_path}</span>
          </button>}/></div>
        <div className={card+" space-y-3 min-w-0"}>
          <div className="flex items-center gap-2 flex-wrap"><Badge status={status(fact)}/><strong className="text-sm break-all">{fact.review?.rule || "候选发现"}</strong>
            {fact.finding_id && <span className={muted}>#{fact.finding_id}</span>}</div>
          <p className="break-words text-sm">{fact.review ? fact.review.file+" · 第 "+fact.review.line+" 行" : "尚未关联漏洞记录"}</p>
          <ReviewerResult info={fact.review?.reviewer} confidence={fact.review?.ai_confidence} verdict={fact.review?.ai_verdict} />
          <button className="btn-action" onClick={()=>link(reviewKey(fact))}>查看证据链</button>
          <Page items={current} key={key} render={f=><Evidence key={f.id} fact={f} link={link}/>}/>
          {fact.review && fact.review.status!=="fixed" && <fieldset disabled={busy} className="space-y-2">
            <label className={muted}>复核备注<input className="input w-full" maxLength={500} value={note} onChange={e=>setNote(e.target.value)} placeholder="标记误报时必须填写原因"/></label>
            <div className="flex flex-wrap gap-2">
              {status(fact)!=="confirmed" && <button className="btn-primary" disabled={!current.some(f=>f.evidence.some(e=>e.evidence_type==="code_slice" && e.repository_revision===data.run.repository_revision && e.file_path===fact.review?.file && e.line_start<=fact.review.line && e.line_end>=fact.review.line))} onClick={()=>void update("confirmed")}>人工确认</button>}
              {status(fact)!=="false_positive" && <button className="btn-action" onClick={()=>void update("false_positive")}>标记误报</button>}
              {status(fact)!=="unreviewed" && <button className="btn-action" onClick={()=>void update("unreviewed")}>恢复待复核</button>}
            </div>
          </fieldset>}
        </div>
      </div>}
  </div>;
}

function Library({facts,link,files}:{facts:Fact[];link:Link;files:boolean}) {
  const [query,setQuery]=useState("");
  const [type,setType]=useState("");
  const visible=facts.filter(f=>(!type||type===f.fact_type)&&!isLog(f)&&
    [f.summary,...f.evidence.map(e=>e.file_path)].join(" ").toLowerCase().includes(query.toLowerCase()));
  const paths=new Map<string,Fact[]>();
  if(files) for(const f of visible) for(const path of new Set(f.evidence.map(e=>e.file_path))){
    const list=paths.get(path)??[];list.push(f);paths.set(path,list);
  }
  const folders=new Map<string,string[]>();
  for(const path of [...paths.keys()].sort()){
    const folder=path.slice(0,path.lastIndexOf("/")+1)||"项目根目录";
    const entries=folders.get(folder)??[];entries.push(path);folders.set(folder,entries);
  }
  return <div className="space-y-2">
    <div className="flex flex-wrap gap-2">
      <input className="input flex-1 min-w-0" placeholder="按文件名或内容查找" aria-label="查找证据" value={query} onChange={e=>setQuery(e.target.value)}/>
      <select className="input !w-auto" aria-label="记录类型" value={type} onChange={e=>setType(e.target.value)}>
        <option value="">全部类型</option>{["code_fact","vuln_hypothesis","candidate_finding"].map(t=><option key={t} value={t}>{readable(t)}</option>)}
      </select>
    </div>
    <p className={muted}>无证据的工具调用已移至执行日志。文件视图只列出有路径的记录。</p>
    {files ? <Page items={[...folders.keys()]} key={query+type} render={folder=>
      <details key={folder} className="p-2" open={folders.size===1 || !!query}>
        <summary className="cursor-pointer text-sm break-all font-medium">{folder}　<span className={muted}>{folders.get(folder)!.length} 个文件</span></summary>
        <div className="pl-4"><Page items={folders.get(folder)!} render={path=>
      <details key={path} className="py-3"><summary className="cursor-pointer text-sm break-all">{path.split("/").pop()} <span className={muted}> · {paths.get(path)!.length} 条记录</span></summary>
        <Page items={paths.get(path)!} render={f=><Evidence key={f.id} fact={f} file={path} link={link}/>}/>
      </details>}/></div></details>}/> : <Page items={visible} key={query+type} render={f=><Evidence key={f.id} fact={f} link={link}/>}/>}
  </div>;
}

const events:Record<string,string>={skill_document:"读取方法附件",planner_started:"开始规划",planner_finished:"完成规划",task_started:"任务开始",task_finished:"任务结束",tool_call:"调用只读工具",tool_rejected:"工具请求被拒绝",candidate_linked:"关联候选发现",llm_fallback:"模型降级",run_finished:"运行结束",run_started:"运行开始",run_failed:"运行失败",worker_started:"开始执行",worker_finished:"执行结束"};
function Timeline({run,poll,task,facts,link}:{run:number;poll:number;task?:number;facts:Fact[];link:Link}) {
  const [only,setOnly]=useState(!!task);
  const [tools,setTools]=useState(false);
  const [pages,setPages]=useState(1);
  const query=useAsyncData(async()=>{
    let cursor:number|undefined;
    const rows:EventRow[]=[];
    for(let i=0;i<pages;i++){
      const page=await api.deepAuditEvents(run,100,cursor);
      rows.push(...page.events);cursor=page.next_id??undefined;
      if(!cursor)break;
    }
    return {rows,cursor};
  },[run,poll,pages]);
  const rows=(query.data?.rows??[]).filter(e=>!only||Number(e.payload?.task_id)===task);
  const records=facts.filter(f=>isLog(f)&&(!only||f.task_id===task));
  return <div className="space-y-3">
    <div className="flex flex-wrap gap-2">
      <button className={chip(!tools)} onClick={()=>setTools(false)}>时间轴</button>
      <button className={chip(tools)} onClick={()=>setTools(true)}>无证据工具记录 · {records.length}</button>
      {task && <label className="text-xs self-center"><input type="checkbox" checked={only} onChange={e=>setOnly(e.target.checked)}/> 仅任务 #{task}</label>}
    </div>
    {query.error && <InlineMessage tone="error">{query.error}</InlineMessage>}
    {tools ? <Page items={records} render={f=><Evidence key={f.id} fact={f} link={link}/>}/> :
      <><p className={muted}>最新事件在前 · 已加载 {rows.length} 条</p>
        <Page items={rows} key={String(only)} render={event=>{
          const p=event.payload??{}, type=String(p.type||event.event_type);
          return <details key={event.id} className="relative ml-2 border-l border-surface-border py-3 pl-5">
            <summary className="flex flex-wrap items-center gap-2 cursor-pointer text-sm">
              <span className={"absolute -left-1 h-2 w-2 rounded-full "+(event.level==="warn"?"bg-amber-500":event.level==="error"?"bg-red-500":"bg-cyan-500")}/>
              <time className={muted}>{formatDateTime(event.created_at)}</time>
              <strong>{events[type]||"执行记录"}</strong>
              {!!p.task_id && <span>任务 #{String(p.task_id)}</span>}{!!p.tool && <span className={muted}>{String(p.tool)}</span>}
              {!!p.status && <Badge status={String(p.status)}/>}<span className={muted+" ml-auto"}>技术详情</span>
            </summary>
            <pre className="whitespace-pre-wrap break-all p-2 text-xs">{JSON.stringify(p,null,2)}</pre>
          </details>;
        }}/>
        {query.data?.cursor && <button disabled={query.loading} className="btn-action" onClick={()=>setPages(n=>n+1)}>加载更早的事件</button>}
      </>}
  </div>;
}
function Team({data,facts}:{data:Summary;facts:Fact[]}) {
  const config=data.run.config_snapshot;
  const names=[...new Set([...data.tasks.map(t=>actor(data,t.agent_id)),...(config.lineup?.workers??[]).map(r=>actor(data,r.slug))])];
  const stages=config.audit_config?.team;
  const steps=[
    {label:"任务规划",content:config.skills?.length ? "按 Skill 分配" : config.planner_result?.fallback_reason ? "内置规划（降级）" : config.lineup?.planner?.slug || "内置规划"},
    {label:"执行团队",content:names.length ? names.map(name=>{
      const tasks=data.tasks.filter(t=>actor(data,t.agent_id)===name);
      const tokens=tasks.map(t=>t.budget_usage?.total_tokens);
      return <div key={name} className="mb-1">{name}<p className={muted}>完成 {tasks.filter(t=>state(t)==="completed").length}/{tasks.length} 项 · {facts.filter(f=>tasks.some(t=>t.id===f.task_id)).reduce((n,f)=>n+f.evidence.length,0)} 条证据
        {tokens.length>0 && tokens.every(n=>n!=null) && " · "+tokens.reduce<number>((n,t)=>n+(t||0),0).toLocaleString()+" Token"}</p></div>;
    }) : "等待分配"},
    ...(["reviewer","reporter"] as const).flatMap(k=>{
      const result=config.advisory?.[k];
      return stages?.[k]||result ? [{label:k==="reviewer"?"复核":"摘要",content:(stages?.[k]||"")+" · "+(result?readable(result.status):"暂无记录")}] : [];
    }),
  ];
  return <section className={card}>
    <h3 className="font-medium text-sm">团队协作 <span className={muted}>　执行中 {data.active_tasks.length} / {data.task_concurrency_limit??1}</span></h3>
    <div className="mt-3 flex flex-col sm:flex-row gap-2 items-stretch">{steps.map((step,i)=>
      <div key={step.label} className="flex flex-col sm:flex-row flex-1 items-center gap-2 min-w-0">
        {i>0 && <ArrowRight size={16} className="rotate-90 sm:rotate-0 text-slate-400 shrink-0"/>}
        <div className="w-full min-w-0 self-stretch rounded-lg bg-[var(--bg-muted)] p-3 text-sm break-words">
          <p className={muted}>{step.label}</p>{step.content}
        </div>
      </div>)}</div>
  </section>;
}

export function historySummary(tasks: Task[]) {
  const limited=tasks.filter(t=>t.status==="failed" && t.coverage==="history_limit");
  if (!limited.length) return null;
  const saved=limited.every(t=>t.saved_code_count!=null)
    ? limited.reduce((n,t)=>n+(t.saved_code_count??0),0) : null;
  return {
    task_ids:limited.map(t=>t.id),
    saved_code_count:saved,
    message:limited.length+" 项任务触发单任务对话长度限制"+
      (saved==null ? "，证据数量未知" : "，保留 "+saved+" 条代码证据")+
      "。该限制按字符计算，调高总 Token 或轮次不会改变它。",
  };
}

function downloadSummary(name:string, content:string, type:string) {
  const a=document.createElement("a");
  a.href=URL.createObjectURL(new Blob([content],{type}));
  a.download=name;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),1000);
}

export function AuditWorkspace({data,poll,changed,destination,onAsset,configuration}:{
  data:Summary;poll:number;changed:()=>void;destination?:GraphDestination;onAsset?:(d:GraphDestination)=>void;configuration:ReactNode;
}) {
  const run=data.run.id;
  const [tab,setTab]=useState<Tab>(destination?.taskId?"证据关系图":"审计概览");
  const [view,setView]=useState("关系图");
  const [target,setTarget]=useState<string|undefined>(destination?.taskId?"task:"+destination.taskId:undefined);
  const [reviewFilter,setReviewFilter]=useState("");
  const [review,setReview]=useState<number>();
  const [taskFilter,setTaskFilter]=useState("");
  const [taskLog,setTaskLog]=useState<number>();
  const query=useAsyncData(async()=>{
    let after=0;
    const list:Fact[]=[];
    do {
      const page=await api.deepAuditFacts(run,undefined,after);
      list.push(...page.facts);
      if(!page.next_id||page.next_id<=after)break;
      after=page.next_id;
    }while(true);
    return list;
  },[run,poll]);
  const facts=query.data??[];
  const groups=useMemo(()=>{
    const map=new Map<string,Fact[]>();
    for(const f of facts) if(f.fact_type==="candidate_finding"||f.finding_id){
      const key=reviewKey(f);
      const rows=map.get(key)??[];rows.push(f);map.set(key,rows);
    }
    return [...map.values()];
  },[facts]);
  const go=(next:Tab)=>{
    setTaskFilter("");setTaskLog(undefined);setReview(undefined);setReviewFilter("");
    setTab(next);
  };
  const link:Link=id=>{setTarget(id);setView("关系图");go("证据关系图");};
  const stopped=data.tasks.filter(t=>t.status==="failed" || ["budget_exhausted","no_model"].includes(state(t)));
  const done=data.tasks.filter(t=>state(t)==="completed").length;
  const reasons=new Map<string,number[]>();
  for(const t of stopped) {
    const reason=stopReason(t);
    const ids=reasons.get(reason) ?? [];
    ids.push(t.id);
    reasons.set(reason,ids);
  }
  const savedTasks=stopped.filter(t=>(t.saved_code_count??0)>0);
  const skipped=data.tasks.filter(t=>t.status==="skipped");
  const pending=groups.filter(([f])=>f.review?.status==="unreviewed").length;
  const confirmed=groups.filter(([f])=>f.review?.status==="confirmed").length;
  const evidence=new Set(facts.flatMap(f=>f.evidence.map(e=>e.id))).size;
  const budget=data.budget_usage;
  const config=data.run.config_snapshot;
  const policy=budget.policy ?? config.policy;
  const reserved=Object.values(budget.reserved_tokens??{}).reduce((a,b)=>a+b,0);
  const remaining=policy?.max_total_tokens!=null && budget.total_tokens!=null
    ? Math.max(0,policy.max_total_tokens-budget.total_tokens-reserved) : null;
  const metrics=[
    {name:"调查任务",value:data.tasks.length,icon:ListChecks,open:()=>go("调查任务")},
    {name:"证据记录",value:evidence,icon:Files,open:()=>{go("证据关系图");setView("文件");}},
    {name:"待复核",value:pending,icon:ClipboardCheck,open:()=>{go("漏洞复核");setReviewFilter("unreviewed");}},
    {name:"已确认",value:confirmed,icon:ShieldCheck,open:()=>{go("漏洞复核");setReviewFilter("confirmed");}},
  ];
  const history=historySummary(data.tasks);
  const planner=data.planner_summary;
  const groupsByStatus=planner?.task_groups ?? {no_progress:planner?.stalled_ids??[]};
  const overview=planner && [
    "Planner 汇总 · 复用历史记录 "+planner.history_count+" 条（去重）",
    ...Object.entries(groupsByStatus).filter(([,ids])=>ids.length).map(([key,ids])=>{
      const label=({duplicate_call:"重复调用",no_progress:"无进展",tool_failures:"工具连续失败",
        exception:"执行异常",model_failed:"模型调用失败",uncovered:"未形成结论"} as Record<string,string>)[key] ?? readable(key);
      const numbers=["completed","skipped","pending","running"].includes(key) ? "" : "（#"+ids.join("、#")+"）";
      return label+" "+ids.length+" 项"+numbers;
    }),
  ].join(" · ");
  const exportDisabled=!query.data || !!query.error || query.loading;
  function exportSummary(format:"txt"|"json"){
    if(exportDisabled) return;
    if(format==="txt"){
      const lines=[
        "审计运行 #"+run+" · "+readable(runLabel(data))+" · 扫描 #"+data.scan_id,
        "已完成 "+done+"/"+data.tasks.length+" 项 · 跳过 "+skipped.length+" 项 · 中止或失败 "+stopped.length+" 项",
        "证据记录 "+evidence+" 条 · 待复核 "+pending+" 项 · 已确认 "+confirmed+" 项",
        "模型 "+(budget.llm_rounds??"—")+" 轮 · 工具 "+(budget.tool_calls??"—")+" 次 · Token "+(budget.total_tokens??"—"),
        ...(overview ? [overview] : []),
        ...(history ? [history.message] : []),
        ...(data.resume_blocker ? [data.resume_blocker] : []),
        "", "任务明细（已保存证据不代表已完成调查）",
        ...data.tasks.map(t=>{
          const reason=stopped.includes(t) ? stopReason(t) : t.status==="skipped" ? t.result_summary : "";
          return "#"+t.id+" · "+readable(state(t))+" · 代码证据 "+(t.saved_code_count??"未知")+
            " · 复用历史记录 "+(t.history_count??"未知")+" · 模型轮次 "+(t.budget_usage?.llm_rounds??"未知")+(reason ? " · "+reason : "");
        }),
      ];
      downloadSummary("audit-"+run+".txt","\uFEFF"+lines.join("\r\n"),"text/plain;charset=utf-8");
      return;
    }
    const report={run_id:run,scan_id:data.scan_id,status:data.run.status,revision:data.run.repository_revision,
      usage:budget,completed:done,planned:data.tasks.length,evidence_count:evidence,review_pending:pending,confirmed,
      history_limit:history,planner_summary:planner,
      tasks:data.tasks.map(t=>({id:t.id,history_count:t.history_count??null,progress_log:t.budget_usage?.progress_log??null,
        saved_code_count:t.saved_code_count??null,
        stop_reason:stopped.includes(t) ? stopReason(t) : null,
        skip_reason:t.status==="skipped" ? t.result_summary : null,
        status:t.status==="failed" && ["limited","invalid_output","fallback_verified"].includes(state(t)) ? t.status : state(t),coverage:t.coverage,agent:t.agent_id,goal:title(t)})),
      reviews:groups.map(([f])=>({id:f.finding_id,...f.review}))};
    downloadSummary("audit-"+run+".json",JSON.stringify(report,null,2),"application/json");
  }
  return <div className="space-y-4 min-w-0">
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <Badge status={runLabel(data)}/>
      <span>{config.skills?.map(s=>s.name).join("、")||"内置方法"}</span>
      <span className={muted}>· {config.audit_config?.team.name || "默认团队"} · 耗时 {seconds(budget.elapsed_seconds)}</span>
      <div className="ml-auto flex flex-wrap gap-2">
        <button className="btn-action" disabled={exportDisabled} onClick={()=>exportSummary("txt")}>导出文本摘要</button>
        <button className="btn-action" disabled={exportDisabled} onClick={()=>exportSummary("json")}>导出 JSON</button>
      </div>
    </div>
    {query.error && <InlineMessage tone="error">读取证据失败，统计可能不完整。{query.error}</InlineMessage>}
    <nav className="flex flex-wrap gap-1 border-b border-surface-border" aria-label="审计工作台">
      {tabs.map(t=><button type="button" key={t} aria-current={t===tab?"page":undefined}
        className={"border-b-2 px-3 py-2 text-sm "+(t===tab?"font-semibold text-[var(--text-primary)] border-cyan-500":"border-transparent text-[var(--text-secondary)]")}
        onClick={()=>go(t)}>{t}</button>)}
    </nav>
    {tab==="审计概览" && <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {metrics.map(({icon:Icon,name,value,open})=><button key={name} className={card+" text-left transition-colors hover:border-cyan-500 shadow-sm"} onClick={open}>
          <span className={muted+" flex items-center gap-2"}><Icon size={16} className="text-cyan-600"/>{name}<ChevronRight className="ml-auto" size={13}/></span>
          <span className="mt-1 block text-2xl font-semibold tabular-nums">{!query.data && name!=="调查任务" ? "—" : value}</span>
        </button>)}
      </div>
      <div className={card+" space-y-4"}>
        <div className="grid gap-5 sm:grid-cols-2">
          <Meter name="任务完成度" n={done} max={data.tasks.length}/>
          <Meter name="Token 用量" n={budget.total_tokens??0} max={(budget.policy||config.policy)?.max_total_tokens}/>
        </div>
        <AuditBudgetSummary config={config.audit_config} rounds={policy?.max_llm_rounds} tokens={policy?.max_total_tokens}
          shared={!!config.limit_task_share && data.tasks.filter(t=>t.status!=="skipped").length>1}/>
        <FeeSummary data={data}/>
        <p className={muted}>
          可用 {remaining?.toLocaleString() ?? "—"} Token · 模型 {budget.llm_rounds??"—"} / {policy?.max_llm_rounds??"—"} 轮
          {policy?.max_llm_rounds != null && budget.llm_rounds != null && "（整次运行剩余 " + Math.max(0,policy.max_llm_rounds-budget.llm_rounds) + " 轮）"}
          · 工具 {budget.tool_calls??"—"} / {policy?.max_tool_calls??"—"} 次
          {reserved>0 && " · 预留 "+reserved.toLocaleString()+" Token"}
        </p>
        <div className="flex flex-wrap gap-2">{[...new Set(data.tasks.map(state))].map(s=>
          <button key={s} className="text-xs flex items-center gap-1" onClick={()=>{go("调查任务");setTaskFilter(s);}}><Badge status={s}/>{data.tasks.filter(t=>state(t)===s).length} 项</button>)}</div>
        {overview && <p className="text-sm">{overview}</p>}
        {data.coverage_summary && <p className={muted}>任务完成度仅统计已完成项。{data.coverage_summary.limited.length} 项未标记为完整取证，包含跳过或取证受限的任务。</p>}
      </div>
      {(data.resume_blocker || stopped.length>0) &&
        <button className="w-full text-left flex items-center gap-2 rounded-lg bg-amber-500/10 px-4 py-3 text-sm"
          onClick={()=>go("调查任务")}>
          <AlertCircle className="text-amber-500 shrink-0" size={16}/>
          <span className="min-w-0 break-words">
            {data.resume_blocker && <span className="block">{data.resume_blocker}</span>}
            {history && <span className="block font-medium">{history.message}</span>}
            {savedTasks.length>0 && (!history || stopped.length!==history.task_ids.length) && <span className="block font-medium">
              {savedTasks.length} 项中止任务保留了 {savedTasks.reduce((n,t)=>n+(t.saved_code_count??0),0)} 条代码证据，尚未形成完整结论。
            </span>}
            {Array.from(reasons,([reason,ids])=><span key={reason} className="block">
              {ids.map(id=>"#"+id).join("、")} · {reason}
            </span>)}
            {skipped.length>0 && skipped.every(t=>t.result_summary?.includes("黑板已有")) &&
              <span className="block">{skipped.length} 项因已有相关记录跳过，未计入完成。</span>}
          </span>
          <span className="ml-auto shrink-0 text-xs">查看任务 →</span>
        </button>}
      <details className={card} open={runLabel(data)==="budget_exhausted"}>
        <summary className="cursor-pointer text-sm">任务资源用量</summary>
        <p className={muted+" my-2"}>输入 {budget.prompt_tokens?.toLocaleString()??"—"} · 输出 {budget.completion_tokens?.toLocaleString()??"—"} · 估算 {budget.estimated_tokens?.toLocaleString()??"—"} Token。条形表示占本次已用 Token 的比例。</p>
        {budget.llm_ms != null && <p className={muted}>累计耗时 · 模型 {seconds(budget.llm_ms/1000)} · 工具 {seconds((budget.tool_ms??0)/1000)}</p>}
        {data.tasks.map(t=>{
          const tokens=t.budget_usage?.total_tokens;
          const pct=budget.total_tokens && tokens!=null ? Math.min(100,tokens/budget.total_tokens*100) : 0;
          return <div key={t.id} className="grid grid-cols-[3rem_minmax(0,1fr)_auto] items-center gap-2 text-xs py-1.5">
            <span>#{t.id}</span>
            <div className="min-w-0"><div className="truncate mb-1" title={title(t)}>{title(t)}</div>
              <div className="h-1 rounded bg-slate-400/20"><div className="h-full rounded bg-cyan-500" style={{width:pct+"%"}}/></div>
            </div>
            <span className="tabular-nums">{t.budget_usage?.llm_rounds??"—"} 轮 · {tokens?.toLocaleString()??"—"} Token</span>
          </div>;
        })}
      </details>
      <Team data={data} facts={facts}/>
      <AdvisoryPanel data={config.advisory}/>
      <details className={card}><summary className="cursor-pointer text-sm">运行配置与用量明细</summary>{configuration}</details>
    </>}
    {tab==="证据关系图" && <>
      <div className="flex gap-2">{["关系图","文件","列表"].map(v=><button key={v} className={chip(view===v)} onClick={()=>setView(v)}>{v}</button>)}</div>
      {view==="关系图" ? <AuditGraphPanel key={target||"all"} runId={run} poll={poll} initialNode={target}
        onReview={id=>{go("漏洞复核");setReview(id);}} onAsset={onAsset}/> :
        <Library key={view} files={view==="文件"} facts={facts} link={link}/>}
    </>}
    {tab==="调查任务" && <Tasks data={data} facts={facts} link={link} initial={taskFilter} logs={id=>{go("执行日志");setTaskLog(id);}}/>}
    {tab==="漏洞复核" && <Reviews initial={reviewFilter} data={data} groups={groups} focus={review} link={link} changed={changed}/>}
    {tab==="执行日志" && <Timeline run={run} poll={poll} task={taskLog} facts={facts} link={link}/>}
  </div>;
}
