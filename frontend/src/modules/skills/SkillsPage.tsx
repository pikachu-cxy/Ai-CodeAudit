import { api } from "../../api";
import { navigate } from "../../app/router";
import type { PageContext } from "../../app/pageTypes";
import { AuditSkillManager } from "../../components/AuditSkills";
import { useAsyncData } from "../../shared/hooks/useAsyncData";
import { ErrorState, LoadingState, PageHeader, SectionCard } from "../../shared/ui";

export function SkillsPage(ctx: PageContext) {
  const query = useAsyncData(() => api.listAuditSkills(), [ctx.refreshKey]);
  return <div className="page-container space-y-4">
    <PageHeader title="Skill 管理"
      description="上传自己的审计方法，在扫描详情的「深度审计」中选择已启用的 Skill。带源码证据的发现保存到现有漏洞列表，支持复核和报告导出。"
      actions={<button type="button" className="btn-action" onClick={() => navigate("/tasks")}>前往扫描任务</button>} />
    <SectionCard title="审计方法">
      {query.loading ? <LoadingState label="正在读取 Skill…" />
        : query.error ? <ErrorState message={query.error} onRetry={() => query.reload()} />
        : <AuditSkillManager />}
    </SectionCard>
  </div>;
}
