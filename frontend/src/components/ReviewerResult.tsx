import type { AiVerdict, ReviewerInfo } from "../api";

const checks = { location: "文件与行号", snippet: "代码片段", revision: "版本匹配", linked: "关联证据" };
const labels = { real_vuln: "倾向真实", false_positive: "倾向误报", uncertain: "不确定", pending: "待研判", skipped: "已跳过" };

export function ReviewerResult({ info, confidence, verdict }: {
  info?: ReviewerInfo | null;
  confidence?: number | null;
  verdict?: AiVerdict;
}) {
  if (!info?.evidence?.checks || typeof info.slug !== "string" || !Number.isFinite(info.evidence.score)) return null;
  const missing = Object.entries(checks).filter(([key]) => !info.evidence.checks[key]).map(([, label]) => label);
  return (
    <div className="my-2 space-y-1 text-xs text-slate-400 break-words">
      <p>
        {info.slug === "builtin-reviewer" ? "内置 Reviewer" : "Reviewer · " + info.slug}
        {verdict && " · " + labels[verdict]}
        {confidence != null && " · 模型自评 " + Math.round(confidence * 100) + "%"}
      </p>
      <p>证据完整度 {info.evidence.score}/100 · 每项 25 分，分数不代表漏洞概率</p>
      <p>{missing.length ? "缺少或未核实：" + missing.join("、") : "定位、代码片段、版本和关联证据齐全"}</p>
    </div>
  );
}
