<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  AlertTriangle,
  BookmarkPlus,
  Check,
  FileText,
  Link2,
  Loader2,
  Plus,
  Settings2,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../../api/endpoints';
import type {
  PendingSwarmLaunch,
  ProfileItem,
  SwarmDetail,
  SwarmPrefillPayload,
  SwarmTemplateItem,
} from '../../types';

const props = defineProps<{
  open: boolean;
  launch?: PendingSwarmLaunch | null;
  profiles: ProfileItem[];
  templates: SwarmTemplateItem[];
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'created', swarm: SwarmDetail): void;
  (e: 'open-templates', currentTemplateId?: string): void;
  (e: 'templates-updated', items: SwarmTemplateItem[]): void;
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const loadingPrefill = ref(false);
const submitting = ref(false);
const formError = ref('');

const selectedTemplateId = ref('tpl-incident-triage');
const categoryLabel = ref('事件研判');
const title = ref('');
const missionType = ref('incident_triage');
const goal = ref('');
const background = ref('');
const preservedContextBackground = ref('');
const sourceType = ref('manual');
const sourceId = ref('');
const sourceUrl = ref('');
const parentSwarmIds = ref<string[]>([]);

const tenant = ref('default');
const targetsInput = ref('');
const timeWindow = ref('近 24 小时');
const constraintsNote = ref('');

const criteria = ref<Array<{ id: string; title: string }>>([
  { id: 'c1', title: '核对身份系统中的登录与 MFA 记录' },
  { id: 'c2', title: '对照终端或 VPN 记录确认涉及的设备与账号' },
  { id: 'c3', title: '给出结论、原始证据引用与未确认事项' },
]);

const workers = ref<Array<{ profile: string; title: string }>>([
  { profile: 'incident-triage', title: '身份与告警时间线核查' },
  { profile: 'sec-product-ops', title: '终端与安全策略核查' },
]);
const automatic = ref(true);
const planner = ref('incident-triage');
const verifier = ref('biz-consult');
const synthesizer = ref('incident-triage');
const timeoutSec = ref(1800);
const templateVarValues = ref<Record<string, string>>({});

// Inline "Save as Template" panel state
const showSaveTemplateBox = ref(false);
const saveTemplateMode = ref<'create' | 'update'>('create');
const newTemplateName = ref('');
const newTemplateCategory = ref('事件研判');
const newTemplateDesc = ref('');
const savingTemplate = ref(false);

const enabledProfiles = computed(() =>
  props.profiles.filter((p) => p.enabled)
);

const activeTemplate = computed<SwarmTemplateItem | null>(
  () =>
    props.templates.find((t) => t.id === selectedTemplateId.value) ||
    props.templates[0] ||
    null
);

const selectedProfileSet = computed(() => {
  const names = new Set<string>();
  for (const w of workers.value) {
    if (w.profile) names.add(w.profile);
  }
  if (verifier.value) names.add(verifier.value);
  if (synthesizer.value) names.add(synthesizer.value);
  return props.profiles.filter((p) => names.has(p.name));
});

function hasWriteToolset(p: ProfileItem): boolean {
  return p.enabled_toolsets.some((t) =>
    ['terminal', 'execute_code'].includes(t)
  );
}

function extractLikelyTargets(rawText: string): string[] {
  if (!rawText) return [];
  const results: string[] = [];
  const ipv4Re = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const alertOrHostRe = /\b(?:ALERT-[A-Z0-9-]+|TKT-[A-Z0-9-]+|(?:prod|host|srv|db|app|fin)-[a-zA-Z0-9._-]+)\b/g;
  for (const m of rawText.match(ipv4Re) || []) {
    if (!results.includes(m) && results.length < 6) results.push(m);
  }
  for (const m of rawText.match(alertOrHostRe) || []) {
    if (!results.includes(m) && results.length < 6) results.push(m);
  }
  return results;
}

function composeBackgroundWithContext(
  contextBg: string,
  templateBg: string
): string {
  const ctx = (contextBg || '').trim();
  const tpl = (templateBg || '').trim();
  if (ctx && tpl && !ctx.includes(tpl)) {
    return `${ctx}\n\n【模板核查补充要求】\n${tpl}`;
  }
  return ctx || tpl;
}

function applyTemplateConfig(
  tpl: SwarmTemplateItem,
  options?: { preserveContext?: boolean }
) {
  automatic.value = tpl.default_planning_mode === 'auto';
  planner.value = tpl.default_planner || 'incident-triage';
  selectedTemplateId.value = tpl.id;
  missionType.value = tpl.mission_type || 'incident_triage';
  categoryLabel.value = tpl.category || tpl.label || '事件研判';

  if (options?.preserveContext) {
    // Keep launch title/targets if present, otherwise use template defaults
    if (props.launch?.title) {
      const baseContextTitle = props.launch.title.replace(/^协作研判\s*·\s*/, '');
      title.value = `${tpl.name} · ${baseContextTitle}`.slice(0, 100);
    }
    if (props.launch?.goal) {
      goal.value = props.launch.goal;
    } else if (tpl.default_goal) {
      goal.value = tpl.default_goal;
    }
    background.value = composeBackgroundWithContext(
      preservedContextBackground.value,
      tpl.default_background
    );
  } else {
    if (tpl.default_goal) goal.value = tpl.default_goal;
    background.value = composeBackgroundWithContext(
      preservedContextBackground.value,
      tpl.default_background
    );
  }

  const scope = tpl.default_scope || {};
  tenant.value = scope.tenant || 'default';
  timeWindow.value = scope.time_window || '近 24 小时';
  constraintsNote.value = scope.constraints_note || '';
  if (!targetsInput.value.trim() && scope.targets?.length) {
    targetsInput.value = scope.targets.join(', ');
  }

  if (tpl.default_criteria?.length) {
    criteria.value = tpl.default_criteria.map((c, idx) => ({
      id: c.id || `c${idx + 1}`,
      title: c.title || '',
    }));
  }
  if (tpl.default_workers?.length) {
    workers.value = tpl.default_workers.map((w) => ({
      profile: w.profile,
      title: w.title,
    }));
  }
  if (tpl.default_verifier) verifier.value = tpl.default_verifier;
  if (tpl.default_synthesizer) synthesizer.value = tpl.default_synthesizer;
  timeoutSec.value = tpl.default_timeout_sec || 1800;

  const initVars: Record<string, string> = {};
  for (const v of tpl.variables || []) {
    initVars[v.key] = v.default_value || '';
  }
  templateVarValues.value = initVars;
}

function substituteSwarmVar(text: string, vars: Record<string, string>): string {
  if (!text || !text.includes('{{')) return text;
  return text.replace(/\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,47})\s*\}\}/g, (full, key) =>
    vars[key] && vars[key].trim() ? vars[key].trim() : full
  );
}

function handleTemplateVarInput() {
  const tpl = activeTemplate.value;
  if (!tpl) return;
  const vars = { ...templateVarValues.value };
  if (tpl.id === 'tpl-incident-triage') {
    const en = (vars.event_name || '').trim();
    const ei = (vars.event_id || '').trim();
    if (!en && ei) vars.event_name = `安全事件 ${ei}`;
    if (!ei && en) vars.event_id = '待补充编号';
  }
  if (tpl.default_goal) {
    goal.value = substituteSwarmVar(tpl.default_goal, vars);
  }
  const renderedBg = substituteSwarmVar(tpl.default_background || '', vars);
  background.value = composeBackgroundWithContext(
    preservedContextBackground.value,
    renderedBg
  );
  if (tpl.default_criteria?.length) {
    criteria.value = tpl.default_criteria.map((c, idx) => ({
      id: c.id || `c${idx + 1}`,
      title: substituteSwarmVar(c.title || '', vars),
    }));
  }
  if (vars.time_window && vars.time_window.trim()) {
    timeWindow.value = vars.time_window.trim();
  }
  const evTitle = (vars.event_name || vars.event_id || '').trim();
  if (evTitle && tpl.name) {
    title.value = `${tpl.name} · ${evTitle}`.slice(0, 100);
  }
}

function applyPrefill(data: SwarmPrefillPayload) {
  const tpl = data.template;
  automatic.value = !props.launch?.templateId || tpl?.default_planning_mode === 'auto';
  planner.value = tpl?.default_planner || 'incident-triage';
  selectedTemplateId.value = tpl?.id || props.launch?.templateId || 'tpl-incident-triage';
  missionType.value = tpl?.mission_type || 'incident_triage';
  categoryLabel.value = tpl?.category || tpl?.label || '事件研判';

  title.value = data.title || '';
  goal.value = data.goal || tpl?.default_goal || '';
  sourceType.value = data.source_type || 'manual';
  sourceId.value = data.source_id || '';
  sourceUrl.value = data.source_url || '';
  parentSwarmIds.value = [...(data.parent_swarm_ids || [])];

  // Track dynamic context background from launch or alert/parent prefill
  const launchBg = (props.launch?.background || '').trim();
  const prefillBg = (data.background || '').trim();
  const tplDefaultBg = (tpl?.default_background || '').trim();
  if (launchBg) {
    preservedContextBackground.value = launchBg;
  } else if (prefillBg && prefillBg !== tplDefaultBg) {
    preservedContextBackground.value = prefillBg;
  } else {
    preservedContextBackground.value = '';
  }

  background.value = composeBackgroundWithContext(
    preservedContextBackground.value,
    tplDefaultBg
  );

  tenant.value = data.scope?.tenant || tpl?.default_scope?.tenant || 'default';
  const baseTargets = data.scope?.targets?.length
    ? data.scope.targets
    : data.related_objects?.length
      ? data.related_objects
      : extractLikelyTargets(preservedContextBackground.value);
  targetsInput.value = baseTargets.join(', ');
  timeWindow.value =
    data.scope?.time_window || tpl?.default_scope?.time_window || '近 24 小时';
  constraintsNote.value =
    data.scope?.constraints_note ?? tpl?.default_scope?.constraints_note ?? '';

  criteria.value =
    data.criteria && data.criteria.length > 0
      ? data.criteria.map((c, idx) => ({
          id: c.id || `c${idx + 1}`,
          title: c.title || '',
        }))
      : [
          { id: 'c1', title: '核对身份系统中的登录与 MFA 记录' },
          { id: 'c2', title: '对照终端或 VPN 记录确认涉及的设备与账号' },
          { id: 'c3', title: '给出结论、原始证据引用与未确认事项' },
        ];

  if (tpl?.default_workers?.length) {
    workers.value = tpl.default_workers.map((w) => ({
      profile: w.profile,
      title: w.title,
    }));
  }
  if (tpl?.default_verifier) verifier.value = tpl.default_verifier;
  if (tpl?.default_synthesizer) synthesizer.value = tpl.default_synthesizer;
  timeoutSec.value = tpl?.default_timeout_sec || 1800;

  const initVars: Record<string, string> = {};
  for (const v of tpl?.variables || []) {
    initVars[v.key] = v.default_value || '';
  }
  if (props.launch?.sourceId && initVars.event_id !== undefined && !initVars.event_id) {
    initVars.event_id = props.launch.sourceId;
  }
  templateVarValues.value = initVars;

  // Apply explicit client-side launch overrides (e.g. from ChatWorkspace handoff)
  if (props.launch?.title) {
    if (props.launch?.templateId && tpl?.name) {
      const cleanSessionTitle = props.launch.title.replace(/^协作研判\s*·\s*/, '');
      title.value = `${tpl.name} · ${cleanSessionTitle}`.slice(0, 100);
    } else if (!title.value) {
      title.value = props.launch.title;
    }
  }
  if (props.launch?.goal) {
    goal.value = props.launch.goal;
  }
}

async function initDrawer() {
  formError.value = '';
  showSaveTemplateBox.value = false;
  loadingPrefill.value = true;
  try {
    const prefill = await platformApi.getSwarmPrefill({
      source_type: props.launch?.sourceType,
      source_id: props.launch?.sourceId,
      source_url: props.launch?.sourceUrl,
      parent_swarm_id: props.launch?.parentSwarmId,
      template_id: props.launch?.templateId,
    });
    applyPrefill(prefill);
  } catch (err) {
    formError.value =
      err instanceof Error ? err.message : '加载任务模板预填失败';
  } finally {
    loadingPrefill.value = false;
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (isOpen) {
      initDrawer();
    }
  }
);

function handleSelectTemplate(tpl: SwarmTemplateItem) {
  applyTemplateConfig(tpl, { preserveContext: true });
  emit('toast', `已套用模板「${tpl.name}」的验收标准与智能体分工`, 'info');
}

function toggleSaveAsTemplate() {
  showSaveTemplateBox.value = !showSaveTemplateBox.value;
  if (showSaveTemplateBox.value) {
    const cur = activeTemplate.value;
    if (cur && !cur.is_builtin) {
      saveTemplateMode.value = 'update';
      newTemplateName.value = cur.name;
      newTemplateCategory.value = cur.category || categoryLabel.value;
      newTemplateDesc.value = cur.description || '';
    } else {
      saveTemplateMode.value = 'create';
      newTemplateName.value = title.value.trim()
        ? `${title.value.trim().slice(0, 24)}模板`
        : '';
      newTemplateCategory.value = categoryLabel.value || '事件研判';
      newTemplateDesc.value = goal.value.trim().slice(0, 120);
    }
  }
}

async function handleSaveAsTemplate() {
  formError.value = '';
  const tName = newTemplateName.value.trim();
  if (!tName) {
    formError.value = '请填写要保存的任务模板名称。';
    return;
  }
  const cleanedCriteria = criteria.value
    .map((c, idx) => ({
      id: (c.id || `c${idx + 1}`).trim(),
      title: c.title.trim(),
    }))
    .filter((c) => c.title.length > 0);
  if (cleanedCriteria.length === 0) {
    formError.value = '保存为模板前请至少保留一条有效的验收标准。';
    return;
  }
  const cleanedWorkers = workers.value
    .map((w, idx) => ({
      profile: w.profile.trim(),
      title: w.title.trim() || `并行核查子任务 ${idx + 1}`,
    }))
    .filter((w) => w.profile.length > 0);
  if (cleanedWorkers.length === 0) {
    formError.value = '保存为模板前请至少配置一个并行 Worker 智能体。';
    return;
  }

  savingTemplate.value = true;
  try {
    const payload = {
      name: tName,
      category: newTemplateCategory.value.trim() || categoryLabel.value || '事件研判',
      mission_type: missionType.value || 'incident_triage',
      description:
        newTemplateDesc.value.trim() ||
        goal.value.trim().slice(0, 140) ||
        `${tName}标准多智能体协作流程`,
      default_goal: goal.value.trim(),
      default_background: background.value.trim(),
      default_scope: {
        tenant: tenant.value.trim() || 'default',
        targets: [],
        time_window: timeWindow.value.trim() || '近 24 小时',
        constraints_note: constraintsNote.value.trim(),
      },
      default_criteria: cleanedCriteria,
      default_planning_mode: automatic.value ? 'auto' as const : 'fixed' as const,
      default_planner: planner.value,
      default_candidate_profiles: cleanedWorkers.map(w => w.profile),
      default_workers: cleanedWorkers,
      default_verifier: verifier.value,
      default_synthesizer: synthesizer.value,
      default_timeout_sec: Math.max(
        60,
        Math.min(3600, Number(timeoutSec.value) || 1800)
      ),
      variables: activeTemplate.value?.variables || [],
    };

    let savedTpl: SwarmTemplateItem;
    if (
      saveTemplateMode.value === 'update' &&
      activeTemplate.value &&
      !activeTemplate.value.is_builtin
    ) {
      const res = await platformApi.updateSwarmTemplate(
        activeTemplate.value.id,
        payload
      );
      savedTpl = res.template;
      emit('toast', `已更新任务模板「${savedTpl.name}」`, 'success');
    } else {
      const res = await platformApi.createSwarmTemplate(payload);
      savedTpl = res.template;
      emit('toast', `已将当前配置另存为模板「${savedTpl.name}」`, 'success');
    }

    const listRes = await platformApi.listSwarmTemplates();
    emit('templates-updated', listRes.items);
    selectedTemplateId.value = savedTpl.id;
    categoryLabel.value = savedTpl.category || savedTpl.label;
    showSaveTemplateBox.value = false;
  } catch (err) {
    formError.value =
      err instanceof Error ? err.message : '保存任务模板失败';
  } finally {
    savingTemplate.value = false;
  }
}

function clearSourceReference() {
  sourceType.value = 'manual';
  sourceId.value = '';
  sourceUrl.value = '';
  parentSwarmIds.value = [];
}

function addCriterion() {
  const nextIdx = criteria.value.length + 1;
  criteria.value.push({ id: `c${nextIdx}`, title: '' });
}

function removeCriterion(index: number) {
  if (criteria.value.length <= 1) return;
  criteria.value.splice(index, 1);
}

function addWorker() {
  if (workers.value.length >= 4) return;
  const fallback =
    enabledProfiles.value[
      workers.value.length % Math.max(enabledProfiles.value.length, 1)
    ]?.name || 'incident-triage';
  workers.value.push({
    profile: fallback,
    title: `并行核查子任务 ${workers.value.length + 1}`,
  });
}

function removeWorker(index: number) {
  if (workers.value.length <= 1) return;
  workers.value.splice(index, 1);
}

async function handleSubmit() {
  formError.value = '';
  const trimmedGoal = goal.value.trim();
  if (!trimmedGoal) {
    formError.value = '请填写一句话目标，明确本次协作任务需要回答的核心问题。';
    return;
  }

  const cleanedCriteria = criteria.value
    .map((c, idx) => ({
      id: (c.id || `c${idx + 1}`).trim(),
      title: c.title.trim(),
    }))
    .filter((c) => c.title.length > 0);
  if (cleanedCriteria.length === 0) {
    formError.value = '请至少保留一条有效的验收标准。';
    return;
  }

  const cleanedWorkers = workers.value
    .map((w, idx) => ({
      profile: w.profile.trim(),
      title: w.title.trim() || `并行核查子任务 ${idx + 1}`,
    }))
    .filter((w) => w.profile.length > 0);
  if (cleanedWorkers.length === 0) {
    formError.value = '请至少配置一个并行 Worker 智能体。';
    return;
  }

  if (automatic.value && new Set(cleanedWorkers.map(w => w.profile)).size < 2) {
    formError.value = '自动规划需要至少两个不同的执行角色。';
    return;
  }
  const parsedTargets = targetsInput.value
    .split(/[,，\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  submitting.value = true;
  try {
    const res = await platformApi.createSwarm({
      title: title.value.trim(),
      mission_type: missionType.value,
      goal: trimmedGoal,
      background: background.value.trim(),
      source_type: sourceType.value || 'manual',
      source_id: sourceId.value.trim() || null,
      source_url: sourceUrl.value.trim() || null,
      related_objects: parsedTargets,
      parent_swarm_ids: parentSwarmIds.value,
      scope: {
        tenant: tenant.value.trim() || 'default',
        targets: parsedTargets,
        time_window: timeWindow.value.trim() || '近 24 小时',
        constraints_note: constraintsNote.value.trim(),
      },
      criteria: cleanedCriteria,
      planning_mode: automatic.value ? 'auto' : 'fixed',
      planner: automatic.value ? planner.value : undefined,
      candidate_profiles: automatic.value ? cleanedWorkers.map(w => w.profile) : [],
      workers: automatic.value ? [] : cleanedWorkers,
      verifier: verifier.value,
      synthesizer: synthesizer.value,
      timeout_sec: Math.max(
        60,
        Math.min(3600, Number(timeoutSec.value) || 1800)
      ),
      idempotency_key: `ui-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    });
    emit('toast', '协作任务已创建并进入DBOS 调度', 'success');
    emit('created', res.swarm);
  } catch (err) {
    formError.value =
      err instanceof Error ? err.message : '创建协作任务失败，请稍后重试';
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="fixed inset-0 z-40 flex justify-end bg-slate-950/35 backdrop-blur-[1px]"
      @click.self="emit('close')"
    >
      <aside
        class="w-full max-w-[650px] h-full bg-white dark:bg-[#181b22] border-l border-slate-200 dark:border-[#2a2f3c] flex flex-col shadow-xl"
      >
        <!-- Drawer Header -->
        <div
          class="h-14 shrink-0 px-5 border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-3"
        >
          <div class="min-w-0">
            <h2 class="text-[15px] font-semibold text-slate-900 dark:text-slate-100 truncate">
              新建多智能体协作任务
            </h2>
            <p class="text-[11.5px] text-slate-500 dark:text-slate-400">
              Agno 协作任务 · 并行查证 → 交叉核验 → 结构化汇总
            </p>
          </div>
          <button
            type="button"
            class="w-8 h-8 rounded-md flex items-center justify-center text-slate-500 hover:bg-slate-100 dark:hover:bg-[#222733]"
            aria-label="关闭抽屉"
            @click="emit('close')"
          >
            <X class="w-4 h-4" />
          </button>
        </div>

        <!-- Drawer Body -->
        <div class="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-5">
          <div
            v-if="loadingPrefill"
            class="py-12 flex items-center justify-center gap-2 text-[13px] text-slate-500"
          >
            <Loader2 class="w-4 h-4 animate-spin text-[#1476ff]" />
            <span>正在加载任务模板与关联上下文...</span>
          </div>

          <template v-else>
            <div
              v-if="formError"
              class="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800/60 text-[12.5px] text-rose-700 dark:text-rose-300 flex items-start gap-2"
            >
              <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
              <span>{{ formError }}</span>
            </div>

            <!-- 0. Task Template Switcher Section -->
            <section
              class="p-3.5 rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] space-y-2.5"
            >
              <div class="flex items-center justify-between gap-2">
                <div class="flex items-center gap-1.5 min-w-0">
                  <FileText class="w-3.5 h-3.5 text-[#1476ff] shrink-0" />
                  <span class="text-[12px] font-medium text-slate-800 dark:text-slate-200">
                    选择协作任务模板（一键套用目标、验收标准与分工）
                  </span>
                </div>
                <button
                  type="button"
                  class="text-[11.5px] text-[#1476ff] hover:underline inline-flex items-center gap-1 shrink-0 whitespace-nowrap"
                  @click="emit('open-templates', selectedTemplateId)"
                >
                  <Settings2 class="w-3.5 h-3.5" />
                  <span>管理模板库 ({{ templates.length }})</span>
                </button>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <button
                  v-for="tpl in templates"
                  :key="tpl.id"
                  type="button"
                  :class="[
                    'p-2.5 rounded-md border text-left transition-colors flex flex-col justify-between gap-1',
                    selectedTemplateId === tpl.id
                      ? 'bg-white dark:bg-[#1d222e] border-[#1476ff] text-slate-900 dark:text-slate-100'
                      : 'bg-white/70 dark:bg-[#181b22] border-slate-200/80 dark:border-[#2a2f3c] hover:border-slate-300 dark:hover:border-[#3b4254] text-slate-700 dark:text-slate-300',
                  ]"
                  @click="handleSelectTemplate(tpl)"
                >
                  <div class="flex items-center justify-between gap-1.5">
                    <span class="text-[12.5px] font-medium truncate">
                      {{ tpl.name }}
                    </span>
                    <Check
                      v-if="selectedTemplateId === tpl.id"
                      class="w-3.5 h-3.5 text-[#1476ff] shrink-0"
                    />
                  </div>
                  <div class="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums truncate">
                    {{ tpl.category || tpl.label }} · {{ tpl.default_workers.length }} 节点 · {{ tpl.default_criteria.length }} 项标准
                  </div>
                </button>
              </div>

              <div
                v-if="activeTemplate?.description"
                class="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed"
              >
                {{ activeTemplate.description }}
                <span
                  v-if="preservedContextBackground"
                  class="text-[#1476ff] dark:text-[#6ea8ff] ml-1"
                >
                  · 已自动融合当前会话/告警上下文
                </span>
              </div>

              <!-- Optional Template Variables -->
              <div
                v-if="activeTemplate?.variables && activeTemplate.variables.length > 0"
                class="pt-2 border-t border-slate-200/80 dark:border-[#2a2f3c] space-y-2"
              >
                <div class="text-[11.5px] font-medium text-slate-700 dark:text-slate-200">
                  模板变量快捷填充
                  <span
                    v-if="activeTemplate.id === 'tpl-incident-triage'"
                    class="text-[11px] font-normal text-slate-500 ml-1"
                  >
                    （输入事件名称或事件编号即可自动填充下方目标与标准）
                  </span>
                </div>
                <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <div v-for="v in activeTemplate.variables" :key="v.key">
                    <label class="block text-[11px] text-slate-500 mb-0.5">
                      {{ v.label }} <span class="font-mono">{{ v.key }}</span>
                    </label>
                    <input
                      v-model="templateVarValues[v.key]"
                      type="text"
                      :placeholder="v.placeholder || `请输入 ${v.key}`"
                      class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px] focus:outline-none focus:border-[#1476ff]"
                      @input="handleTemplateVarInput"
                    />
                  </div>
                </div>
              </div>
            </section>

            <!-- 1. Name & Type -->
            <section class="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div class="sm:col-span-2">
                <label
                  class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1"
                >
                  任务名称（选填，留空将按目标自动生成）
                </label>
                <input
                  v-model="title"
                  type="text"
                  maxlength="100"
                  placeholder="例如：高危外联告警多维度研判"
                  class="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[13px] focus:outline-none focus:border-[#1476ff]"
                />
              </div>
              <div>
                <label
                  class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1"
                >
                  任务类型
                </label>
                <div
                  class="h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] bg-slate-50 dark:bg-[#14171f] text-[13px] text-slate-700 dark:text-slate-300 flex items-center justify-between"
                >
                  <span class="truncate">{{ categoryLabel }}</span>
                  <span class="text-[11px] font-mono text-slate-400">v2.2</span>
                </div>
              </div>
            </section>

            <!-- 2. Background & Source Info -->
            <section class="space-y-2">
              <div class="flex items-center justify-between">
                <label
                  class="text-[12px] font-medium text-slate-700 dark:text-slate-300"
                >
                  背景与来源信息
                </label>
                <button
                  v-if="sourceId || parentSwarmIds.length > 0"
                  type="button"
                  class="text-[11.5px] text-slate-500 hover:text-rose-600 dark:hover:text-rose-400"
                  @click="clearSourceReference"
                >
                  移除关联来源
                </button>
              </div>
              <div
                v-if="sourceId || parentSwarmIds.length > 0"
                class="px-3 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-slate-50 dark:bg-[#14171f] text-[12px] text-slate-600 dark:text-slate-300 flex flex-wrap items-center gap-x-2 gap-y-1"
              >
                <Link2 class="w-3.5 h-3.5 text-[#1476ff] shrink-0" />
                <span v-if="sourceId" class="font-mono">
                  来源：{{ sourceType }} / {{ sourceId }}
                </span>
                <span v-if="parentSwarmIds.length > 0" class="font-mono">
                  继承任务：{{ parentSwarmIds.join(', ') }}
                </span>
              </div>
              <textarea
                v-model="background"
                rows="3"
                placeholder="补充告警摘要、已知 IOC、相关工单或前序调查线索..."
                class="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] leading-relaxed focus:outline-none focus:border-[#1476ff]"
              />
            </section>

            <!-- 3. One-line Goal -->
            <section>
              <label
                class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                一句话目标 <span class="text-rose-500">*</span>
              </label>
              <textarea
                v-model="goal"
                rows="2"
                placeholder="明确本次多智能体协作要回答的核心问题（例如：研判告警是否涉及真实失陷并确认受影响账号与主机）"
                class="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[13px] leading-relaxed focus:outline-none focus:border-[#1476ff]"
              />
            </section>

            <!-- 4. Editable Criteria List -->
            <section class="space-y-2">
              <div class="flex items-center justify-between">
                <label
                  class="text-[12px] font-medium text-slate-700 dark:text-slate-300"
                >
                  验收标准清单（汇总节点将逐条评估满足度与证据缺口）
                </label>
                <button
                  type="button"
                  class="inline-flex items-center gap-1 text-[12px] text-[#1476ff] hover:underline"
                  @click="addCriterion"
                >
                  <Plus class="w-3.5 h-3.5" />
                  新增标准
                </button>
              </div>
              <div class="space-y-1.5">
                <div
                  v-for="(item, idx) in criteria"
                  :key="idx"
                  class="flex items-center gap-2"
                >
                  <span
                    class="w-7 text-right text-[11.5px] font-mono text-slate-400 shrink-0 tabular-nums"
                  >
                    {{ item.id || `c${idx + 1}` }}
                  </span>
                  <input
                    v-model="item.title"
                    type="text"
                    placeholder="填写可核验的具体验收项..."
                    class="flex-1 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
                  />
                  <button
                    type="button"
                    :disabled="criteria.length <= 1"
                    class="w-7 h-7 rounded flex items-center justify-center text-slate-400 hover:text-rose-500 disabled:opacity-30"
                    title="删除此项"
                    @click="removeCriterion(idx)"
                  >
                    <Trash2 class="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </section>

            <!-- 5. Scope & Constraints vs Actual Profile Tool Permissions -->
            <section class="space-y-3 pt-1 border-t border-slate-200 dark:border-[#2a2f3c]">
              <div>
                <div class="text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-2">
                  范围与操作要求（写入 Agent 执行指令）
                </div>
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5 mb-2.5">
                  <div>
                    <label class="block text-[11px] text-slate-500 mb-1">
                      核查对象（逗号分隔主机 / IP / 账号 / 告警号）
                    </label>
                    <input
                      v-model="targetsInput"
                      type="text"
                      placeholder="10.20.4.18, host-fin-03, alice"
                      class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
                    />
                  </div>
                  <div class="grid grid-cols-2 gap-2">
                    <div>
                      <label class="block text-[11px] text-slate-500 mb-1">
                        时间窗
                      </label>
                      <input
                        v-model="timeWindow"
                        type="text"
                        placeholder="近 24 小时"
                        class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
                      />
                    </div>
                    <div>
                      <label class="block text-[11px] text-slate-500 mb-1">
                        租户 / 环境
                      </label>
                      <input
                        v-model="tenant"
                        type="text"
                        placeholder="default"
                        class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
                      />
                    </div>
                  </div>
                </div>
                <input
                  v-model="constraintsNote"
                  type="text"
                  placeholder="可选：补充本次任务备注约束（默认直接沿用所选 Profile 已配置权限）"
                  class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
                />
              </div>

              <!-- Inherited Profile tool permissions -->
              <div
                class="p-3 rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] space-y-2"
              >
                <div class="flex items-center justify-between gap-2">
                  <span
                    class="inline-flex items-center gap-1.5 text-[12px] font-medium text-slate-700 dark:text-slate-200"
                  >
                    <ShieldCheck class="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                    参与 Profile 已确认权限（直接沿用 Profile 配置）
                  </span>
                  <span class="text-[11px] text-slate-400">同步 Profile</span>
                </div>
                <div
                  v-if="selectedProfileSet.length === 0"
                  class="text-[11.5px] text-slate-500"
                >
                  协作节点将直接使用对应 Profile 中已配置的工具与知识库权限。
                </div>
                <div v-else class="divide-y divide-slate-200/70 dark:divide-[#262b38]">
                  <div
                    v-for="p in selectedProfileSet"
                    :key="p.name"
                    class="py-1.5 first:pt-0 last:pb-0 flex items-center justify-between gap-3 text-[11.5px]"
                  >
                    <div class="min-w-0">
                      <span class="font-medium text-slate-800 dark:text-slate-200">
                        {{ p.display_name }}
                      </span>
                      <span class="text-slate-400 font-mono ml-1.5">
                        {{ p.name }}
                      </span>
                      <div class="text-[11px] text-slate-500 truncate mt-0.5">
                        工具集：{{ p.enabled_toolsets.join(' · ') || '沿用 Profile 默认配置' }}
                        <span v-if="p.bound_kb_ids.length">
                          · 知识库 {{ p.bound_kb_ids.length }} 个
                        </span>
                      </div>
                    </div>
                    <span
                      :class="[
                        'text-[11px] font-medium shrink-0',
                        hasWriteToolset(p)
                          ? 'text-[#1476ff] dark:text-[#6ea8ff]'
                          : 'text-emerald-600 dark:text-emerald-400',
                      ]"
                    >
                      沿用 Profile 权限
                    </span>
                  </div>
                </div>
              </div>
            </section>

            <!-- 6. Role Assignment & Timeout -->
            <section class="space-y-3 pt-1 border-t border-slate-200 dark:border-[#2a2f3c]">
              <div class="flex items-center justify-between">
                <span class="text-[12px] font-medium text-slate-700 dark:text-slate-300">
                  <label class="flex items-center gap-2"><input v-model="automatic" type="checkbox" />自动规划</label>
                  <label v-if="automatic" class="mt-2 flex items-center gap-2">规划者
                    <select v-model="planner" class="border rounded p-1 bg-transparent">
                      <option v-for="p in enabledProfiles" :key="p.name" :value="p.name">{{ p.display_name }}</option>
                    </select>
                  </label>
                  {{ automatic ? '从下方候选角色中分派子任务，再核验与汇总' : '固定分工 · 并行执行、核验与汇总' }}
                </span>
                <button
                  v-if="workers.length < 4"
                  type="button"
                  class="inline-flex items-center gap-1 text-[12px] text-[#1476ff] hover:underline"
                  @click="addWorker"
                >
                  <Plus class="w-3.5 h-3.5" />
                  增加并行 Worker
                </button>
              </div>

              <div class="space-y-2">
                <div
                  v-for="(w, idx) in workers"
                  :key="idx"
                  class="grid grid-cols-12 gap-2 items-center"
                >
                  <select
                    v-model="w.profile"
                     :class="automatic ? 'col-span-11' : 'col-span-5'"
                    class="h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px]"
                  >
                    <option
                      v-for="p in enabledProfiles"
                      :key="p.name"
                      :value="p.name"
                    >
                      {{ p.display_name }} ({{ p.name }})
                    </option>
                    <option
                      v-if="!enabledProfiles.some((p) => p.name === w.profile)"
                      :value="w.profile"
                    >
                      {{ w.profile }}
                    </option>
                  </select>
                  <input
                    v-if="!automatic" v-model="w.title"
                    type="text"
                    placeholder="该 Worker 负责查证的方向"
                    class="col-span-6 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px]"
                  />
                  <button
                    type="button"
                    :disabled="workers.length <= 1"
                    class="col-span-1 h-8 flex items-center justify-center text-slate-400 hover:text-rose-500 disabled:opacity-30"
                    title="移除该 Worker"
                    @click="removeWorker(idx)"
                  >
                    <Trash2 class="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-3 gap-2.5 pt-1">
                <div>
                  <label class="block text-[11px] text-slate-500 mb-1">
                    核验节点 (Verifier)
                  </label>
                  <select
                    v-model="verifier"
                    class="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px]"
                  >
                    <option
                      v-for="p in enabledProfiles"
                      :key="p.name"
                      :value="p.name"
                    >
                      {{ p.display_name }}
                    </option>
                    <option
                      v-if="!enabledProfiles.some((p) => p.name === verifier)"
                      :value="verifier"
                    >
                      {{ verifier }}
                    </option>
                  </select>
                </div>
                <div>
                  <label class="block text-[11px] text-slate-500 mb-1">
                    汇总节点 (Synthesizer)
                  </label>
                  <select
                    v-model="synthesizer"
                    class="w-full h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px]"
                  >
                    <option
                      v-for="p in enabledProfiles"
                      :key="p.name"
                      :value="p.name"
                    >
                      {{ p.display_name }}
                    </option>
                    <option
                      v-if="!enabledProfiles.some((p) => p.name === synthesizer)"
                      :value="synthesizer"
                    >
                      {{ synthesizer }}
                    </option>
                  </select>
                </div>
                <div>
                  <label class="block text-[11px] text-slate-500 mb-1">
                    超时时间（秒）
                  </label>
                  <input
                    v-model.number="timeoutSec"
                    type="number"
                    min="60"
                    max="3600"
                    step="60"
                    class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] tabular-nums"
                  />
                </div>
              </div>
            </section>

            <!-- Inline Save-as-Template Box -->
            <section
              v-if="showSaveTemplateBox"
              class="p-3.5 rounded-lg border border-[#1476ff]/40 bg-[#1476ff]/5 dark:bg-[#1476ff]/10 space-y-2.5"
            >
              <div class="flex items-center justify-between">
                <span class="text-[12.5px] font-medium text-slate-900 dark:text-slate-100">
                  将当前抽屉中的目标、验收标准与分工保存为任务模板
                </span>
                <button
                  type="button"
                  class="text-[11.5px] text-slate-400 hover:text-slate-600"
                  @click="showSaveTemplateBox = false"
                >
                  收起
                </button>
              </div>

              <div
                v-if="activeTemplate && !activeTemplate.is_builtin"
                class="flex items-center gap-3 text-[12px]"
              >
                <label class="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    v-model="saveTemplateMode"
                    type="radio"
                    value="update"
                  />
                  <span>覆盖更新当前模板（{{ activeTemplate.name }}）</span>
                </label>
                <label class="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    v-model="saveTemplateMode"
                    type="radio"
                    value="create"
                  />
                  <span>另存为新模板</span>
                </label>
              </div>

              <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <input
                  v-model="newTemplateName"
                  type="text"
                  placeholder="输入模板名称（必填）..."
                  class="sm:col-span-2 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px]"
                />
                <input
                  v-model="newTemplateCategory"
                  type="text"
                  placeholder="分类（如：事件研判）"
                  class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px]"
                />
              </div>

              <div class="flex items-center gap-2">
                <input
                  v-model="newTemplateDesc"
                  type="text"
                  placeholder="选填：简要描述该模板适用的研判或排查场景..."
                  class="flex-1 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px]"
                />
                <button
                  type="button"
                  :disabled="savingTemplate"
                  class="h-8 px-3 rounded-md bg-[#1476ff] hover:bg-[#0f64db] disabled:opacity-50 text-white text-[12px] font-medium inline-flex items-center gap-1.5 shrink-0 whitespace-nowrap"
                  @click="handleSaveAsTemplate"
                >
                  <Loader2 v-if="savingTemplate" class="w-3.5 h-3.5 animate-spin" />
                  <span>确认保存模板</span>
                </button>
              </div>
            </section>
          </template>
        </div>

        <!-- Drawer Footer -->
        <div
          class="h-14 shrink-0 px-5 border-t border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] flex items-center justify-between gap-3"
        >
          <button
            type="button"
            :disabled="loadingPrefill"
            class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-white dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-300 inline-flex items-center gap-1.5 whitespace-nowrap"
            @click="toggleSaveAsTemplate"
          >
            <BookmarkPlus class="w-3.5 h-3.5 text-[#1476ff]" />
            <span>{{ showSaveTemplateBox ? '取消存模板' : '另存为模板' }}</span>
          </button>

          <div class="flex items-center gap-2">
            <button
              type="button"
              class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12.5px] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#222733]"
              @click="emit('close')"
            >
              取消
            </button>
            <button
              type="button"
              :disabled="loadingPrefill || submitting"
              class="h-8 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64db] disabled:opacity-50 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5 transition-colors"
              @click="handleSubmit"
            >
              <Loader2 v-if="submitting" class="w-3.5 h-3.5 animate-spin" />
              <span>{{ submitting ? '正在创建...' : '创建并运行' }}</span>
            </button>
          </div>
        </div>
      </aside>
    </div>
  </Teleport>
</template>
