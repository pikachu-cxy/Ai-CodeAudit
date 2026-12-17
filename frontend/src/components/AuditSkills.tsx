import { useEffect, useState } from "react";
import { api, type AuditSkill } from "../api";

const button = "btn-action";

export function AuditSkillManager() {
  const [skills, setSkills] = useState<AuditSkill[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [defaults, setDefaults] = useState<{id: string; version: string}[]>([]);
  const [preview, setPreview] = useState<Awaited<ReturnType<typeof api.validateSkillBundle>> | null>(null);
  const [selectedPaths, setSelectedPaths] = useState<string[]>([]);
  const [detail, setDetail] = useState<AuditSkill | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const load = async () => { const [rows, saved] = await Promise.all([api.listAuditSkills(), api.getSkillDefaults()]); setSkills(rows); setDefaults(saved.skills); };
  useEffect(() => { void load().catch(e => setMessage(String(e))); }, []);
  const act = async (work: () => Promise<unknown>) => {
    setBusy(true); setMessage("");
    try { await work(); } catch (e) { setMessage(String(e)); } finally { setBusy(false); }
  };
  return <div className="space-y-4">
    <p className="text-sm text-[var(--text-secondary)]">安装不同审计方法，在新建扫描或扫描详情的 AI 审计中选择方法。安装后需启用；更新请使用新版本号，历史运行保留原内容。</p>
    <div className="rounded-lg border border-surface-border p-3 space-y-3">
      <label className="block text-sm">上传 Skill ZIP 或 SKILL.md（最大 20 MiB）
        <input type="file" accept=".zip,.md" disabled={busy} className="block mt-2" onChange={e => { setFile(e.target.files?.[0] || null); setPreview(null); setMessage(""); }} />
      </label>
      <p className="text-xs text-[var(--text-muted)]">ZIP 解压前后均限 20 MiB，最多 256 个条目、6 个方法。SKILL.md 和 audit.yaml 不限字符数。可附 audit.yaml 指定版本，否则按内容生成版本号。参考文档按需读取，脚本和二进制文件仅保存。</p>
      <button type="button" className={button} disabled={!file || busy} onClick={() => void act(async () => { if (file) { const result = await api.validateSkillBundle(file); setPreview(result); setSelectedPaths(result.skills.map(s => s.path)); } })}>校验并预览</button>
      {preview && <div className="space-y-2">
        {preview.errors.map(error => <p key={error.path} role="alert" className="text-sm text-[var(--text-warning)]">{error.path || "根目录"} · {error.message}</p>)}
        {preview.skills.map(item => <div key={item.path} className="rounded-lg border border-surface-border p-2">
          <label><input type="checkbox" checked={selectedPaths.includes(item.path)} onChange={e => setSelectedPaths(old => e.target.checked ? [...old, item.path] : old.filter(p => p !== item.path))} /> {item.manifest.name} · {item.manifest.id}@{item.manifest.version}</label>
          <p className="text-xs">目录：{item.path || "根目录"} · 主文件 {item.instructions.length.toLocaleString()} 字符 · 参考文档 {Object.keys(item.reference_sizes).length} 份（{Object.values(item.reference_sizes).reduce((n, size) => n + size, 0).toLocaleString()} 字符） · 二进制文件 {item.binary_files.length} · 工具：{item.manifest.tools.join("、")}</p>
          {item.stored_files.length > 0 && <p className="text-xs text-[var(--text-muted)]">仅保存的其他文件（含配置或脚本）共 {item.stored_files.length} 份</p>}
          <details><summary className="text-xs">查看方法及文件</summary><pre className="max-h-64 overflow-auto whitespace-pre-wrap text-xs">{item.instructions}</pre><p className="text-xs break-all">{Object.entries(item.reference_sizes).map(([path, size]) => <span className="block" key={path}>{path} · {size.toLocaleString()} 字符</span>)}{[...item.stored_files, ...item.binary_files].join("、")}</p></details>
        </div>)}
        <button type="button" className={button} disabled={busy || !file || !selectedPaths.length} onClick={() => void act(async () => {
          if (file) { await api.installSkillBundle(file, selectedPaths); setPreview(null); setMessage("已安装，请在列表中启用相应版本。"); await load(); }
        })}>安装所选版本</button>
      </div>}
    </div>
    {message && <p role="status" className="text-sm text-[var(--text-warning)]">{message}</p>}
    {skills.map(skill => <div key={`${skill.id}@${skill.version}`} className="rounded-lg border border-surface-border p-3 space-y-2">
      <p className="font-medium">{skill.name} <span className="text-xs text-[var(--text-secondary)]">{skill.version} · {skill.enabled ? "已启用" : "未启用"}</span></p>
      <p className="text-xs text-[var(--text-secondary)]">{skill.manifest.description}</p>
      <div className="flex flex-wrap gap-2">
        <button type="button" className={button} disabled={busy} onClick={() => void act(async () => { if (skill.enabled && !window.confirm("停用后将从系统及各项目默认设置中移除此版本，是否继续？")) return; await api.setAuditSkillEnabled(skill.id, skill.version, !skill.enabled); await load(); })}>{skill.enabled ? "停用" : "启用"}</button>
        <button type="button" className={button} disabled={busy || !skill.enabled} onClick={() => void act(async () => { const exists = defaults.some(d => d.id === skill.id && d.version === skill.version); const next = defaults.filter(d => d.id !== skill.id); if (!exists) next.push({id: skill.id, version: skill.version}); await api.setSkillDefaults(next); await load(); })}>{defaults.some(d => d.id === skill.id && d.version === skill.version) ? "取消默认" : "设为默认"}</button>
        <button type="button" className={button} disabled={busy} onClick={() => void act(async () => setDetail(await api.auditSkillDetail(skill.id, skill.version)))}>查看方法</button>
        <button type="button" className={button} disabled={busy} onClick={() => void act(() => api.downloadAuditSkill(skill.id, skill.version))}>下载包 / 模板</button>
      </div>
    </div>)}
    {detail && <div className="rounded-lg border border-surface-border p-3 space-y-2">
      <div className="flex justify-between"><strong>{detail.name} · {detail.version}</strong><button type="button" onClick={() => setDetail(null)}>关闭详情</button></div>
      <p className="break-all text-xs text-[var(--text-secondary)]">SHA-256：{detail.sha256}</p>
      <p className="text-xs">工具：{detail.manifest.tools.join("、")}</p>
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap text-xs">{detail.instructions}</pre>
      {Object.entries(detail.references || {}).map(([path, content]) => <details key={path}><summary>{path}</summary><pre className="max-h-60 overflow-auto whitespace-pre-wrap text-xs">{content}</pre></details>)}
    </div>}
  </div>;
}
