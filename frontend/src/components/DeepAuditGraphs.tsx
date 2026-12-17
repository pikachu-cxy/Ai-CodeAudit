import { useEffect, useMemo, useRef, useState } from "react";
import { api, type AuditGraph, type AuditGraphNode } from "../api";
import { useAsyncData } from "../shared/hooks/useAsyncData";
import { CodeViewer } from "./CodeViewer";

const labels: Record<string, string> = {
  project: "项目", module: "模块", endpoint: "接口", handler: "处理器",
  planner: "计划", task: "调查任务", fact: "事实", evidence: "证据", finding: "发现",
  high:"高危",medium:"中危",critical:"严重",low:"低危",info:"提示",
  unreviewed: "待复核", false_positive: "误报", fixed: "已修复", partial: "部分完成", cancelled: "已停止",
  running: "运行中", pending: "排队中", failed: "异常", completed: "完成",
  interrupted: "中断", skipped: "沿用此前结果", uncovered: "未覆盖", unknown: "未知覆盖",
  covered: "已调查", incomplete: "未完成 / 未覆盖", unplanned: "未安排",
  deterministic: "规则调查", deterministic_verified: "已用规则核查",
  deterministic_uncovered: "规则未覆盖", candidate: "候选", confirmed: "已人工确认",
  reused: "沿用已核查结果", audited_no_candidates: "已审计，零候选", invalid_output: "模型输出异常",
  fallback_error: "模型异常，规则回退", fallback_timeout: "模型超时，规则回退",
  budget_exhausted: "预算耗尽", exception: "任务异常", source_changed: "源码版本变化",
};
const translated = (value: unknown) => labels[String(value)] ?? String(value ?? "—");
const text = (node: AuditGraphNode, key: string) => String(node.data[key] ?? "");

export type GraphDestination = { runId: number; taskId?: number; assetId?: string; assetGraphId?: number };

function GraphView({ graph, mode, selected, onSelect, expanded }: {
  graph: AuditGraph; mode: "asset" | "audit"; selected?: string; onSelect: (id: string) => void; expanded?: string;
}) {
  const [zoom, setZoom] = useState(1);
  const frame = useRef<HTMLDivElement>(null);
  const viewport = useRef<HTMLDivElement>(null);
  const layout = useMemo(() => {
    const incoming = new Map<string, string[]>();
    for (const edge of graph.edges) {
      if (edge.type !== "references") incoming.set(edge.target, [...(incoming.get(edge.target) ?? []), edge.source]);
    }
    const order = mode === "asset" ? ["project", "module", "endpoint", "handler"] : ["planner", "task", "fact", "evidence"];
    const featured = new Set(graph.nodes.filter(node => node.type === "endpoint").slice(0, 30).map(node => node.id));
    const selectedNode = graph.nodes.find(node => node.id === selected);
    const moduleId = selectedNode?.type === "module" ? selected : selectedNode?.data.module_id;
    const visible = graph.nodes.filter(node => mode === "asset"
      ? node.type === "handler" ? incoming.get(node.id)?.includes(expanded ?? "") || node.id === selected
        : node.type !== "endpoint" || featured.has(node.id) || node.id === selected || text(node, "module_id") === moduleId
      : true);
    const points = new Map<string, { x: number; y: number }>();
    let height = 180;
    for (let depth = 0; depth < order.length; depth++) {
      const column = visible.filter(n => n.type === order[depth] || (mode==="audit" && depth===3 && n.type==="finding"));
      if (mode === "asset" && depth >= 2) column.sort((a, b) => text(a, "file").localeCompare(text(b, "file")) || a.label.localeCompare(b.label));
      const occupied = new Set<number>();
      for (const node of column) {
        const parent = (incoming.get(node.id) ?? []).map(id => points.get(id)).find(Boolean);
        let row = parent ? Math.round((parent.y - 24) / 82) : 0;
        while (occupied.has(row)) row++;
        occupied.add(row);
        points.set(node.id, { x: 22 + depth * 248, y: 24 + row * 82 });
        height = Math.max(height, 110 + row * 82);
      }
    }
    return { points, visible, height, width: 24 + order.length * 248 };
  }, [graph, mode, expanded, selected]);

  useEffect(() => {
    const container = viewport.current;
    if (selected && container) {
      const node = Array.from(container.querySelectorAll<HTMLButtonElement>("button[data-node]"))
        .find(button => button.dataset.node === selected);
      if (!node) return;
      const a = node.getBoundingClientRect();
      const b = container.getBoundingClientRect();
      if (a.left < b.left || a.right > b.right) container.scrollLeft += a.left - b.left - 18;
      if (a.top < b.top || a.bottom > b.bottom) container.scrollTop += a.top - b.top - 18;
    }
  }, [selected]);

  return <div ref={frame} className="rounded-xl bg-[var(--bg-raised)] border border-surface-border overflow-hidden">
    <div className="flex flex-wrap items-center gap-2 p-2 border-b border-surface-border">
      <button className="btn-action" aria-label="缩小" onClick={() => setZoom(z => Math.max(.5, z - .15))}>−</button>
      <button className="btn-action" aria-label="重置缩放" onClick={() => setZoom(1)}>{Math.round(zoom * 100)}%</button>
      <button className="btn-action" aria-label="放大" onClick={() => setZoom(z => Math.min(1.75, z + .15))}>+</button>
      <button className="btn-action" onClick={()=>setZoom(Math.min(1,(viewport.current?.clientWidth||layout.width)/layout.width))}>适应宽度</button>
      {document.fullscreenEnabled && <button className="btn-action" onClick={()=>{if(document.fullscreenElement) void document.exitFullscreen();else void frame.current?.requestFullscreen();}}>切换全屏</button>}
      <span className="text-xs text-slate-500">{mode === "asset" ? "实线：有定位依据 · 虚线：目录归类 · 选择模块或接口展开邻居" : "实线表示直接关联，虚线表示引用。点击节点查看详情。"}</span>
    </div>
    <div ref={viewport} tabIndex={0} aria-label={mode === "asset" ? "资产图画布" : "审计图画布"} className="overflow-auto max-h-[460px] audit-canvas">
      <div className="relative" style={{ width: layout.width * zoom, height: layout.height * zoom }}>
        <div className="absolute left-0 top-0" style={{ width: layout.width, height: layout.height, transformOrigin: "top left", transform: `scale(${zoom})` }}>
          <svg className="absolute inset-0 pointer-events-none" width={layout.width} height={layout.height} aria-hidden="true">
            {graph.edges.map(edge => {
              const a = layout.points.get(edge.source), b = layout.points.get(edge.target);
              if (!a || !b) return null;
              const start = a.x + 206, end = b.x, mid = (start + end) / 2;
              return <path key={edge.id} d={`M${start} ${a.y + 30} C${mid} ${a.y + 30},${mid} ${b.y + 30},${end} ${b.y + 30}`}
                fill="none" stroke={edge.source === selected || edge.target === selected ? "#06b6d4" : "#8495aa"}
                strokeWidth="1.5" strokeDasharray={edge.verified && edge.type !== "references" ? undefined : "5 5"} />;
            })}
          </svg>
          {layout.visible.map(node => {
            const point = layout.points.get(node.id)!;
            const overlay = graph.overlay?.[node.id];
            const state = node.type==="task" && node.data.coverage==="budget_exhausted" ? "budget_exhausted" : node.type === "endpoint" || node.type === "module"
              ? overlay?.some(t => t.status === "running") ? "running"
                : ["incomplete", "confirmed", "candidate", "reused", "deterministic", "audited_no_candidates"].find(s => overlay?.some(t => t.coverage === s)) ?? (graph.run_id ? "unplanned" : "")
              : text(node, node.type === "finding" ? "review_status" : "status");
            return <button key={node.id} data-node={node.id} data-state={state} aria-pressed={selected === node.id}
              className={`absolute h-[62px] w-[206px] rounded-lg border px-3 text-left shadow-sm transition-colors ${selected === node.id ? "border-cyan-500 bg-[var(--bg-input)]" : state === "running" ? "border-cyan-500/60 bg-surface" : "border-surface-border bg-[var(--bg-input)] hover:border-slate-400"}`}
              style={{ left: point.x, top: point.y, ...(mode==="audit" ? {borderLeftWidth:4,borderLeftColor:({planner:"#64748b",task:"#3b82f6",fact:"#0891b2",evidence:"#8b5cf6",finding:"#d97706"} as Record<string,string>)[node.type]} : {}) }} onClick={() => onSelect(node.id)} onDoubleClick={()=>{if(mode==="audit") frame.current?.parentElement?.querySelector<HTMLElement>("[data-node-detail]")?.scrollIntoView({block:"nearest"});}} title={node.label}>
              <span className="block truncate text-[11px] text-slate-500">{translated(node.type)}{state ? ` · ${translated(state)}` : ""}{node.type === "task" && node.data.agent_id ? ` · ${text(node, "agent_id")==="deep-audit-worker" ? "内置执行" : text(node, "agent_id")}` : ""}</span>
              <span className="block truncate text-sm font-semibold">{node.label}</span>
            </button>;
          })}
        </div>
      </div>
    </div>
  </div>;
}

export function AssetGraphPanel({ scanId, destination, onTask }: {
  scanId: number; destination?: GraphDestination; onTask: (target: GraphDestination) => void;
}) {
  const [runId, setRunId] = useState(destination?.runId ?? 0);
  const [selected, setSelected] = useState<string | undefined>(destination?.assetId);
  const [tick, setTick] = useState(0);
  const [busy, setBusy] = useState(false);
  const [buildError, setBuildError] = useState("");
  const runs = useAsyncData(() => api.deepAuditRuns(scanId), [scanId, tick]);
  useEffect(() => {
    if (!runs.data?.runs.some(run => run.id === runId && run.is_active)) return;
    const timer = window.setInterval(() => setTick(n => n + 1), 3000);
    return () => window.clearInterval(timer);
  }, [runId, runs.data]);
  const query = useAsyncData(() => api.assetGraph(scanId, runId || undefined), [scanId, runId, tick]);
  const graph = query.data?.run_id === (runId || null) ? query.data : null;
  const node = graph?.nodes.find(node => node.id === selected);
  async function build() {
    setBusy(true); setBuildError("");
    try { await api.buildAssetGraph(scanId); setRunId(0); setTick(n => n + 1); }
    catch (e) { setBuildError(String(e)); }
    finally { setBusy(false); }
  }

  return <section className="card space-y-4 p-4" aria-label="资产图详情">
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div><h2 className="font-semibold">源码资产图</h2><p className="text-xs text-slate-500">按源码版本和范围保存结构；切换运行可查看调查覆盖。</p></div>
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2 text-sm">审计运行
          <select className="input-field" value={runId} onChange={e => { setRunId(+e.target.value); setSelected(undefined); }}>
            <option value={0}>最近快照 · 不叠加运行</option>
            {runs.data?.runs.map(run => <option key={run.id} value={run.id}>运行 #{run.id} · {translated(run.status)}</option>)}
          </select>
        </label>
        <button className="btn-action" onClick={() => void build()} disabled={busy}>{busy ? "生成中…" : "生成当前源码资产图"}</button>
      </div>
    </div>
    {(buildError || query.error) && <p role="status" className="text-sm text-slate-500">{buildError || query.error}</p>}
    {graph && <>
      <p className="break-all font-mono text-xs text-slate-500">快照 #{graph.asset_graph_id} · {graph.repository_revision}{graph.truncated ? " · 展示已达资产数量上限" : ""}</p>
      <GraphView graph={graph} mode="asset" selected={selected} onSelect={setSelected} expanded={selected} />
      {node && <div className="rounded-lg border border-surface-border p-3 space-y-2">
        <strong>{node.label}</strong>
        {node.data.file != null && <p className="font-mono text-xs">{text(node, "file")}:{text(node, "line")} · {text(node, "handler")}</p>}
        {runId > 0 && <div className="flex flex-wrap gap-2">
          {(graph.overlay?.[node.id] ?? []).map(task =>
            <button key={task.id} className="btn-action" onClick={() => onTask({ runId, taskId: task.id })}>
              定位任务 #{task.id} · {task.label} · {translated(task.status === "running" ? task.status : task.coverage)}
            </button>)}
          {!graph.overlay?.[node.id]?.length && <span className="text-xs text-slate-500">此资产未安排直接关联任务</span>}
        </div>}
      </div>}
    </>}
  </section>;
}

function branchGraph(graph:AuditGraph, root?:string):AuditGraph {
  if(!root) return graph;
  const included=new Set([root]);
  // Follow stored edges separately in each direction, never from a common planner to unrelated tasks.
  for(const reverse of [true,false]) {
    const queue=[root], visited=new Set(queue);
    for(const id of queue) for(const edge of graph.edges) {
      if((reverse ? edge.target : edge.source)!==id) continue;
      const next=reverse ? edge.source : edge.target;
      if(!visited.has(next)){visited.add(next);queue.push(next);included.add(next);}
    }
  }
  for(const edge of graph.edges) if(included.has(edge.source) && edge.target.startsWith("evidence:")) included.add(edge.target);
  return {...graph,nodes:graph.nodes.filter(n=>included.has(n.id)),edges:graph.edges.filter(e=>included.has(e.source)&&included.has(e.target))};
}

export function AuditGraphPanel({ runId, poll, destination, onAsset, initialNode, onReview }: {
  initialNode?:string; onReview?:(id:number)=>void;
  runId: number; poll: number; destination?: GraphDestination; onAsset?: (target: GraphDestination) => void;
}) {
  const query = useAsyncData(() => api.auditGraph(runId), [runId, poll]);
  const initial = initialNode || (destination?.taskId ? "task:"+destination.taskId : undefined);
  const [selected,setSelected]=useState(initial);
  const [branch,setBranch]=useState<string|undefined>(initial);
  const [queryText,search]=useState("");
  const [sourceKey,setSourceKey]=useState<{id:number;node:string}|null>(null);
  const source=useAsyncData(()=>sourceKey ? api.auditEvidenceSource(runId,sourceKey.id) : Promise.resolve(null),[runId,sourceKey]);
  const graph=query.data?.run_id===runId ? query.data : null;
  const first=graph?.nodes.find(n=>n.type==="finding") ?? graph?.nodes.find(n=>n.type==="task");
  const root=branch ?? first?.id;
  const focused=useMemo(()=>graph ? branchGraph(graph,root) : null,[graph,root]);
  if(query.error && !graph) return <p role="status">图加载失败 {query.error}。请切换到文件或列表。</p>;
  if(!graph || !focused) return <p>正在加载关系图…</p>;
  const node=graph.nodes.find(n=>n.id===(selected||root));
  const select=(id:string)=>{setSelected(id);setSourceKey(null);};
  const focus=(id:string)=>{setBranch(id);select(id);};
  const adjacent=new Set(graph.edges.flatMap(e=>e.source===node?.id?[e.target]:e.target===node?.id?[e.source]:[]));
  const related=graph.nodes.filter(n=>adjacent.has(n.id));
  const options=graph.nodes.filter(n=>n.type!=="planner" && (queryText ? [n.label,n.data.agent_id,n.data.file,n.data.status,n.id].join(" ").toLowerCase().includes(queryText.toLowerCase()) : ["task","finding"].includes(n.type)||n.id===root));
  return <section aria-label="审计图详情" className="space-y-3">
    <div className="flex flex-wrap gap-2">
      <input aria-label="搜索关系图" className="input min-w-0 flex-1" placeholder="搜索文件、任务或角色" value={queryText} onChange={e=>search(e.target.value)}/>
      <select className="input !w-auto max-w-full sm:max-w-[50%]" aria-label="聚焦关联记录" value={root&&options.some(n=>n.id===root)?root:""} onChange={e=>focus(e.target.value)}>
        <option value="">全部关系</option>{!options.length && <option disabled>无匹配记录</option>}
        {options.map(n=><option key={n.id} value={n.id}>{translated(n.type)} · {n.label.slice(0,72)}</option>)}
      </select>
    </div>
    <p data-testid="worker-count" className="text-xs text-[var(--text-muted)]">显示 {focused.nodes.length} / {graph.nodes.length} 个节点 · 执行中 {graph.active_tasks?.length ?? 0} / {graph.task_concurrency_limit ?? 1}{graph.truncated ? " · 图谱仅含部分记录，请在列表中查看完整证据" : ""}</p>
    {query.error && <p role="status">刷新失败 {query.error}</p>}
    {!focused.nodes.length ? <p>当前图谱未包含此记录。<button className="btn-action" onClick={()=>focus("")}>显示全部</button></p> :
      <GraphView graph={focused} mode="audit" selected={node?.id} onSelect={select}/>}
    {node && <div data-node-detail className="rounded-lg border border-surface-border p-4 space-y-2 text-sm">
      <strong className="break-words">{node.label}</strong>
      {root!==node.id && <button className="btn-action ml-2" onClick={()=>focus(node.id)}>只看关联</button>}
      {node.type === "planner" && <p>来源：{text(node, "source") || "等待计划"} {text(node, "fallback_reason")}</p>}
      {node.type === "task" && <>
        <p>{text(node, "agent_id")} · {translated(node.data.status)} · {translated(node.data.coverage)}</p>
        <p className="text-xs text-slate-500">{text(node, "started_at")} {text(node, "finished_at")}</p>
        {node.data.budget_usage != null && <details className="text-xs"><summary>用量明细</summary><pre className="whitespace-pre-wrap break-all">{JSON.stringify(node.data.budget_usage,null,2)}</pre></details>}
        <p className="whitespace-pre-wrap text-xs">{text(node, "summary")}</p>
        {Array.isArray(node.data.asset_ids) && node.data.asset_ids.map((assetId: string) =>
          <button key={assetId} className="btn-action" onClick={() => onAsset?.({ runId, assetId, assetGraphId: graph.asset_graph_id })}>返回资产图定位入口</button>)}
      </>}
      {node.type === "fact" && <p>来源：{text(node, "source")} · 原始运行 #{text(node, "origin_run_id")}，任务 #{text(node, "origin_task_id")}</p>}
      {node.type === "finding" && <p>{translated(node.data.review_status)} · {translated(text(node, "severity").toLowerCase())} <button className="btn-action" onClick={()=>onReview?.(Number(node.data.finding_id))}>前往复核</button></p>}
      {node.type === "evidence" && <>
        <p className="break-all font-mono text-xs">{text(node, "file_path")}:{text(node, "line_start")}–{text(node, "line_end")} · {text(node, "repository_revision")}</p>
        {node.data.evidence_type === "code_slice" &&
          <button className="btn-action" onClick={() => setSourceKey({ id: Number(node.data.id), node: node.id })}>查看证据源码</button>}
        {sourceKey?.node === node.id && source.error && <p role="status">{source.error}</p>}
        {sourceKey?.node === node.id && !source.loading && source.data && <CodeViewer content={source.data.content}
          windowStart={source.data.line_start} highlightStart={source.data.line_start}
          highlightEnd={source.data.line_end} fileLabel={source.data.file_path} />}
      </>}
      {related.length > 0 && <div className="flex flex-wrap gap-2">
        {related.slice(0, 40).map(item => <button className="btn-action max-w-full truncate" key={item.id} onClick={() => focus(item.id)}>
          {translated(item.type)} · {item.label}
        </button>)}
      </div>}
    </div>}
  </section>;
}
