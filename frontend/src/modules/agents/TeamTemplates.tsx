import { useEffect, useState } from "react";
import { api, type AuditSettings, type TeamSpec } from "../../api";

type Saved = TeamSpec & {name: string; version: number; id?: string};
export function TeamTemplates({team,apply}:{team:TeamSpec;apply:(t:TeamSpec)=>boolean}) {
  const [data,setData] = useState<AuditSettings>();
  const [local] = useState<Saved[]>(() => {
    try {
      const list = JSON.parse(localStorage.getItem("audit.team.templates.v1") || "[]");
      return Array.isArray(list) ? list.filter(t=>t?.team && Array.isArray(t.team.workers) && Array.isArray(t.team.focus)).map(t=>({...t.team,name:t.name,version:t.version})) : [];
    } catch { return []; }
  });
  const [name,setName] = useState("");
  const [msg,setMsg] = useState("");
  const [busy,setBusy] = useState(false);
  const load = () => api.auditSettings().then(setData);
  useEffect(()=>{void load().catch(e=>setMsg(String(e)));},[]);
  const update = async (id?: string) => {
    setBusy(true);
    try {
      if (id !== undefined) {
        await api.auditDefaults({...data?.layers.system,team_id:id});
        setMsg("已更新系统默认阵容。");
      } else {
        const saved = await api.publishTeam({...team,name:name.trim()});
        setMsg("已发布 " + saved.name + " v" + saved.version + "，可在扫描时选择。");
      }
      await load();
    } catch(e) {setMsg(String(e));} finally {setBusy(false);}
  };
  const versions: Saved[] = [...(data?.teams ?? []), ...local];
  return <fieldset disabled={busy || !data} className="space-y-2 md:col-span-2">
    <p className="text-xs text-[var(--text-muted)]">管理员可发布团队共用的阵容版本。模板只记录角色标识和审计方向，执行时读取角色的当前配置。历史本机模板可载入后发布。</p>
    <div className="grid gap-2 sm:grid-cols-3">
      <input className="input" maxLength={48} aria-label="阵容名称" placeholder="阵容名称" value={name} onChange={e=>setName(e.target.value)} />
      <button type="button" className="btn-action" onClick={()=>void update()} disabled={!name.trim() || !team.focus.length}>发布新版本</button>
      <select className="input" aria-label="载入阵容" value="" onChange={e=>{
        const item = versions[Number(e.target.value)];
        if(!item || !apply(item)) {setMsg("角色已变更或停用，请检查配置。");return;}
        setName(item.name);setMsg("已载入 " + item.name);
      }}>
        <option value="" disabled>载入已有阵容</option>
        {versions.map((t,i)=><option key={i} value={i}>{t.id ? "" : "本机 · "}{t.name} v{t.version}</option>)}
      </select>
    </div>
    <label className="text-xs">系统默认阵容
      <select className="input mt-1" value={data?.effective.team_id ?? ""} onChange={e=>void update(e.target.value)}>
        <option value="">内置阵容</option>
        {data?.teams.map(t=><option key={t.id} value={t.id}>{t.name} v{t.version}</option>)}
      </select>
    </label>
    {msg && <p role="status" className="text-xs">{msg}</p>}
  </fieldset>;
}
