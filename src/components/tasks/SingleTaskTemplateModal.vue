<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  AlertTriangle,
  Copy,
  FileText,
  Loader2,
  Play,
  Plus,
  Search,
  Trash2,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../../api/endpoints';
import type {
  ProfileItem,
  SingleTaskTemplateItem,
  SingleTaskTemplatePayload,
  TemplateVariableDef,
} from '../../types';

const props = defineProps<{
  open: boolean;
  templates: SingleTaskTemplateItem[];
  profiles: ProfileItem[];
  initialTemplateId?: string | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'updated', templates: SingleTaskTemplateItem[], selectedId?: string): void;
  (e: 'use-template', template: SingleTaskTemplateItem): void;
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const searchQuery = ref('');
const selectedId = ref('');
const isCreatingNew = ref(false);
const saving = ref(false);
const deleting = ref(false);
const formError = ref('');

const formId = ref('');
const formName = ref('');
const formCategory = ref('事件研判');
const formDescription = ref('');
const formAgent = ref('incident-triage');
const formTitle = ref('');
const formGoal = ref('');
const formBoundaries = ref('');
const formTimeoutSec = ref(600);
const formSchemaText = ref('');
const formCriteria = ref<Array<{ id: string; title: string }>>([
  { id: 'c1', title: '给出明确研判结论与关键证据引用' },
]);
const formVariables = ref<TemplateVariableDef[]>([]);

const enabledProfiles = computed(() =>
  props.profiles.filter((p) => p.enabled)
);

const filteredTemplates = computed(() => {
  const q = searchQuery.value.trim().toLowerCase();
  if (!q) return props.templates;
  return props.templates.filter(
    (t) =>
      t.name.toLowerCase().includes(q) ||
      t.id.toLowerCase().includes(q) ||
      (t.category || '').toLowerCase().includes(q) ||
      (t.description || '').toLowerCase().includes(q)
  );
});

const builtinTemplates = computed(() =>
  filteredTemplates.value.filter((t) => t.is_builtin)
);
const customTemplates = computed(() =>
  filteredTemplates.value.filter((t) => !t.is_builtin)
);

const activeTemplate = computed<SingleTaskTemplateItem | null>(() => {
  if (isCreatingNew.value) return null;
  return props.templates.find((t) => t.id === selectedId.value) || null;
});

const isReadOnlyBuiltin = computed(
  () => !isCreatingNew.value && Boolean(activeTemplate.value?.is_builtin)
);

function populateForm(tpl: SingleTaskTemplateItem) {
  formError.value = '';
  formId.value = tpl.id;
  formName.value = tpl.name;
  formCategory.value = tpl.category || '事件研判';
  formDescription.value = tpl.description || '';
  formAgent.value = tpl.default_agent || 'incident-triage';
  formTitle.value = tpl.default_title || '';
  formGoal.value = tpl.default_goal || '';
  formBoundaries.value = tpl.default_boundaries || '';
  formTimeoutSec.value = tpl.default_timeout_sec || 600;
  formSchemaText.value =
    tpl.default_output_schema && Object.keys(tpl.default_output_schema).length > 0
      ? JSON.stringify(tpl.default_output_schema, null, 2)
      : '';
  formCriteria.value =
    tpl.default_criteria?.length > 0
      ? tpl.default_criteria.map((c, i) => ({
          id: c.id || `c${i + 1}`,
          title: c.title || '',
        }))
      : [{ id: 'c1', title: '' }];
  formVariables.value = (tpl.variables || []).map((v) => ({
    key: v.key,
    label: v.label,
    required: Boolean(v.required),
    default_value: v.default_value || '',
    placeholder: v.placeholder || '',
  }));
}

function selectTemplate(tpl: SingleTaskTemplateItem) {
  isCreatingNew.value = false;
  selectedId.value = tpl.id;
  populateForm(tpl);
}

function startNewTemplate(baseTpl?: SingleTaskTemplateItem | null) {
  isCreatingNew.value = true;
  formError.value = '';
  const suffix = Math.random().toString(36).slice(2, 6);
  if (baseTpl) {
    populateForm(baseTpl);
    const cleanBase = baseTpl.id.replace(/^tpl-/, '');
    formId.value = `tpl-${cleanBase}-${suffix}`.slice(0, 48);
    formName.value = `${baseTpl.name}（副本）`;
  } else {
    formId.value = `tpl-st-${suffix}`;
    formName.value = '';
    formCategory.value = '事件研判';
    formDescription.value = '';
    formAgent.value = enabledProfiles.value[0]?.name || 'incident-triage';
    formTitle.value = '单次任务 · {{target}}';
    formGoal.value = '针对目标 {{target}} 开展只读安全核查，明确异常原因与风险等级。';
    formBoundaries.value = '仅执行只读检索，不修改线上生产配置。';
    formTimeoutSec.value = 600;
    formSchemaText.value = '';
    formCriteria.value = [
      { id: 'c1', title: '确认 {{target}} 的状态与异常指标' },
      { id: 'c2', title: '给出核查证据与人工复核建议' },
    ];
    formVariables.value = [
      {
        key: 'target',
        label: '核查目标',
        required: true,
        default_value: '',
        placeholder: '例如：host-prod-01 或事件编号',
      },
    ];
  }
}

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) return;
    searchQuery.value = '';
    formError.value = '';
    const target =
      props.templates.find((t) => t.id === props.initialTemplateId) ||
      props.templates[0];
    if (target) selectTemplate(target);
    else startNewTemplate(null);
  },
  { immediate: true }
);

function detectVariablesFromTexts() {
  if (isReadOnlyBuiltin.value) return;
  const texts = [
    formTitle.value,
    formGoal.value,
    formBoundaries.value,
    ...formCriteria.value.map((c) => c.title),
  ];
  const tokenRe = /\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,47})\s*\}\}/g;
  const macros = new Set(['today', 'yesterday', 'run_time', 'week_start']);
  const seen = new Set(formVariables.value.map((v) => v.key));
  for (const txt of texts) {
    for (const m of txt.matchAll(tokenRe)) {
      const key = m[1];
      if (macros.has(key) || seen.has(key)) continue;
      seen.add(key);
      formVariables.value.push({
        key,
        label: key,
        required: true,
        default_value: '',
        placeholder: `请输入 ${key}`,
      });
    }
  }
  emit('toast', '已从模板文本自动识别占位变量', 'info');
}

function addVariable() {
  if (isReadOnlyBuiltin.value) return;
  formVariables.value.push({
    key: `var_${formVariables.value.length + 1}`,
    label: `变量 ${formVariables.value.length + 1}`,
    required: true,
    default_value: '',
    placeholder: '',
  });
}

function removeVariable(idx: number) {
  if (isReadOnlyBuiltin.value) return;
  formVariables.value.splice(idx, 1);
}

function addCriterion() {
  if (isReadOnlyBuiltin.value) return;
  formCriteria.value.push({ id: `c${formCriteria.value.length + 1}`, title: '' });
}

function removeCriterion(idx: number) {
  if (isReadOnlyBuiltin.value) return;
  formCriteria.value.splice(idx, 1);
}

async function refreshTemplatesAndEmit(nextSelectId?: string) {
  const res = await platformApi.listSingleTaskTemplates();
  emit('updated', res.items, nextSelectId);
  if (nextSelectId) {
    const found = res.items.find((t) => t.id === nextSelectId);
    if (found) {
      isCreatingNew.value = false;
      selectedId.value = found.id;
      populateForm(found);
    }
  }
}

async function handleSave() {
  if (isReadOnlyBuiltin.value) return;
  formError.value = '';

  const trimmedName = formName.value.trim();
  if (!trimmedName) {
    formError.value = '请填写任务模板名称。';
    return;
  }
  const trimmedId = formId.value.trim().toLowerCase();
  if (!trimmedId || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(trimmedId)) {
    formError.value = '模板标识仅允许小写字母、数字、中划线或下划线，且需以字母或数字开头。';
    return;
  }
  if (!formGoal.value.trim()) {
    formError.value = '请填写模板预设目标 (Default Goal)。';
    return;
  }

  let parsedSchema: Record<string, unknown> = {};
  if (formSchemaText.value.trim()) {
    try {
      const obj = JSON.parse(formSchemaText.value);
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error('not object');
      }
      parsedSchema = obj as Record<string, unknown>;
    } catch {
      formError.value = '输出 JSON Schema 格式不合法，请填写合法 JSON 对象或留空。';
      return;
    }
  }

  const cleanedVars = formVariables.value
    .map((v) => ({
      key: v.key.trim(),
      label: (v.label || v.key).trim(),
      required: Boolean(v.required),
      default_value: (v.default_value || '').trim(),
      placeholder: (v.placeholder || '').trim(),
    }))
    .filter((v) => /^[a-zA-Z_][a-zA-Z0-9_]{0,47}$/.test(v.key));

  const cleanedCriteria = formCriteria.value
    .map((c, idx) => ({
      id: (c.id || `c${idx + 1}`).trim(),
      title: c.title.trim(),
    }))
    .filter((c) => c.title.length > 0);

  const payload: SingleTaskTemplatePayload = {
    id: trimmedId,
    name: trimmedName,
    category: formCategory.value.trim() || '事件研判',
    description: formDescription.value.trim(),
    default_agent: formAgent.value.trim() || 'incident-triage',
    default_title: formTitle.value.trim(),
    default_goal: formGoal.value.trim(),
    default_boundaries: formBoundaries.value.trim(),
    default_criteria: cleanedCriteria,
    default_output_schema: parsedSchema,
    default_timeout_sec: Math.max(5, Math.min(3600, Number(formTimeoutSec.value) || 600)),
    variables: cleanedVars,
  };

  saving.value = true;
  try {
    if (isCreatingNew.value) {
      const created = await platformApi.createSingleTaskTemplate(payload);
      emit('toast', `已创建单次任务模板「${created.template.name}」`, 'success');
      await refreshTemplatesAndEmit(created.template.id);
    } else {
      const updated = await platformApi.updateSingleTaskTemplate(
        selectedId.value,
        payload
      );
      emit('toast', `已更新单次任务模板「${updated.template.name}」`, 'success');
      await refreshTemplatesAndEmit(updated.template.id);
    }
  } catch (err) {
    formError.value = err instanceof Error ? err.message : '保存单次任务模板失败';
  } finally {
    saving.value = false;
  }
}

async function handleDelete() {
  if (!activeTemplate.value || activeTemplate.value.is_builtin) return;
  const targetId = activeTemplate.value.id;
  const targetName = activeTemplate.value.name;
  deleting.value = true;
  formError.value = '';
  try {
    await platformApi.deleteSingleTaskTemplate(targetId);
    emit('toast', `已删除模板「${targetName}」`, 'info');
    await refreshTemplatesAndEmit('tpl-single-incident-triage');
  } catch (err) {
    formError.value = err instanceof Error ? err.message : '删除单次任务模板失败';
  } finally {
    deleting.value = false;
  }
}

function handleUseCurrentTemplate() {
  if (activeTemplate.value) {
    emit('use-template', activeTemplate.value);
  }
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="open"
      class="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/45 backdrop-blur-[1px] p-4"
      @click.self="emit('close')"
    >
      <div
        class="w-full max-w-[940px] h-[84vh] max-h-[780px] rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] flex flex-col overflow-hidden"
      >
        <!-- Header -->
        <div
          class="h-14 shrink-0 px-5 border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-4"
        >
          <div class="min-w-0">
            <h2 class="text-[15px] font-semibold text-slate-900 dark:text-slate-100 truncate">
              单次任务模板管理
            </h2>
            <p class="text-[12px] text-slate-500 dark:text-slate-400 truncate">
              沉淀单智能体 Agno 标准化流程与 <code v-pre class="font-mono">{{var}}</code> 预设变量 · 供控制台、定时调度与同步 API 调用复用
            </p>
          </div>
          <button
            type="button"
            class="w-8 h-8 rounded-md flex items-center justify-center text-slate-500 hover:bg-slate-100 dark:hover:bg-[#222733]"
            aria-label="关闭模板管理"
            @click="emit('close')"
          >
            <X class="w-4 h-4" />
          </button>
        </div>

        <!-- Dual-pane body -->
        <div class="flex-1 min-h-0 flex overflow-hidden">
          <!-- Left Sidebar -->
          <aside
            class="w-[268px] shrink-0 border-r border-slate-200 dark:border-[#2a2f3c] bg-slate-50/60 dark:bg-[#14171f] flex flex-col min-h-0"
          >
            <div class="p-3 border-b border-slate-200 dark:border-[#2a2f3c] space-y-2">
              <button
                type="button"
                class="w-full h-8 px-3 rounded-md bg-[#1476ff] hover:bg-[#0f64db] text-white text-[12.5px] font-medium inline-flex items-center justify-center gap-1.5 transition-colors whitespace-nowrap"
                @click="startNewTemplate(null)"
              >
                <Plus class="w-3.5 h-3.5" />
                <span>新建单次模板</span>
              </button>
              <div class="relative">
                <Search
                  class="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                />
                <input
                  v-model="searchQuery"
                  type="text"
                  placeholder="检索模板名称 / 分类..."
                  class="w-full h-8 pl-8 pr-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px] focus:outline-none focus:border-[#1476ff]"
                />
              </div>
            </div>

            <div class="flex-1 min-h-0 overflow-y-auto p-2.5 space-y-4">
              <div v-if="builtinTemplates.length > 0" class="space-y-1">
                <div class="px-2 py-1 text-[11px] font-medium text-slate-400">
                  内置基准模板 ({{ builtinTemplates.length }})
                </div>
                <button
                  v-for="tpl in builtinTemplates"
                  :key="tpl.id"
                  type="button"
                  :class="[
                    'w-full text-left px-3 py-2.5 rounded-lg border transition-colors',
                    !isCreatingNew && selectedId === tpl.id
                      ? 'bg-white dark:bg-[#1d222e] border-[#1476ff] text-slate-900 dark:text-slate-100'
                      : 'border-transparent hover:bg-white/80 dark:hover:bg-[#1b1f2a] text-slate-700 dark:text-slate-300',
                  ]"
                  @click="selectTemplate(tpl)"
                >
                  <div class="text-[13px] font-medium truncate">{{ tpl.name }}</div>
                  <div class="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums truncate">
                    {{ tpl.category }} · {{ tpl.variables.length }} 变量 · 内置
                  </div>
                </button>
              </div>

              <div class="space-y-1">
                <div class="px-2 py-1 text-[11px] font-medium text-slate-400">
                  自定义模板 ({{ customTemplates.length }})
                </div>
                <div
                  v-if="customTemplates.length === 0"
                  class="px-2.5 py-4 text-[12px] text-slate-400 leading-relaxed"
                >
                  暂无自定义模板。可点击「新建单次模板」或基于内置模板复制修改。
                </div>
                <button
                  v-for="tpl in customTemplates"
                  :key="tpl.id"
                  type="button"
                  :class="[
                    'w-full text-left px-3 py-2.5 rounded-lg border transition-colors',
                    !isCreatingNew && selectedId === tpl.id
                      ? 'bg-white dark:bg-[#1d222e] border-[#1476ff] text-slate-900 dark:text-slate-100'
                      : 'border-transparent hover:bg-white/80 dark:hover:bg-[#1b1f2a] text-slate-700 dark:text-slate-300',
                  ]"
                  @click="selectTemplate(tpl)"
                >
                  <div class="text-[13px] font-medium truncate">{{ tpl.name }}</div>
                  <div class="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums truncate">
                    {{ tpl.category }} · {{ tpl.variables.length }} 变量
                  </div>
                </button>
              </div>
            </div>
          </aside>

          <!-- Right Detail Form -->
          <div class="flex-1 min-w-0 flex flex-col min-h-0">
            <div
              class="px-5 py-3 border-b border-slate-200 dark:border-[#2a2f3c] bg-white dark:bg-[#181b22] flex flex-wrap items-center justify-between gap-3 shrink-0"
            >
              <div class="min-w-0">
                <div class="text-[13.5px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {{ isCreatingNew ? '新建单次任务模板' : activeTemplate?.name || '模板详情' }}
                </div>
                <div v-if="isCreatingNew" class="text-[11.5px] text-slate-500 font-mono truncate">
                  <span v-pre>使用 {{var_name}} 声明动态占位变量</span>
                </div>
                <div v-else class="text-[11.5px] text-slate-500 font-mono truncate">
                  {{ `${activeTemplate?.id || ''} · ${isReadOnlyBuiltin ? '系统内置（只读）' : '自定义模板'}` }}
                </div>
              </div>

              <div class="flex items-center gap-2 shrink-0">
                <button
                  v-if="!isCreatingNew && activeTemplate"
                  type="button"
                  class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
                  @click="startNewTemplate(activeTemplate)"
                >
                  <Copy class="w-3.5 h-3.5" />
                  <span>复制衍生</span>
                </button>
                <button
                  v-if="!isCreatingNew && activeTemplate"
                  type="button"
                  class="h-8 px-3 rounded-md bg-[#1476ff]/10 hover:bg-[#1476ff]/18 text-[#1476ff] dark:bg-[#3b8bff]/18 dark:text-[#6ea8ff] text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
                  @click="handleUseCurrentTemplate"
                >
                  <Play class="w-3.5 h-3.5" />
                  <span>以此模板新建任务</span>
                </button>
              </div>
            </div>

            <div class="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-5">
              <div
                v-if="formError"
                class="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800/60 text-[12.5px] text-rose-700 dark:text-rose-300 flex items-start gap-2"
              >
                <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
                <span>{{ formError }}</span>
              </div>

              <div
                v-if="isReadOnlyBuiltin"
                class="p-3 rounded-lg bg-slate-50 dark:bg-[#14171f] border border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-3 text-[12px] text-slate-600 dark:text-slate-300"
              >
                <span class="inline-flex items-center gap-2">
                  <FileText class="w-4 h-4 text-[#1476ff] shrink-0" />
                  <span>内置基准模板受只读保护；如需调整目标、边界或变量，请复制为自定义模板。</span>
                </span>
                <button
                  type="button"
                  class="h-7 px-2.5 rounded-md bg-[#1476ff] hover:bg-[#0f64db] text-white text-[12px] font-medium shrink-0 whitespace-nowrap"
                  @click="startNewTemplate(activeTemplate)"
                >
                  复制为自定义模板
                </button>
              </div>

              <section class="grid grid-cols-1 sm:grid-cols-12 gap-3">
                <div class="sm:col-span-5">
                  <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                    模板名称 <span class="text-rose-500">*</span>
                  </label>
                  <input
                    v-model="formName"
                    type="text"
                    :disabled="isReadOnlyBuiltin"
                    placeholder="例如：事件研判"
                    class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px]"
                  />
                </div>
                <div class="sm:col-span-4">
                  <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                    模板标识 (Slug) <span class="text-rose-500">*</span>
                  </label>
                  <input
                    v-model="formId"
                    type="text"
                    :disabled="!isCreatingNew"
                    placeholder="tpl-st-custom"
                    class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12px] font-mono"
                  />
                </div>
                <div class="sm:col-span-3">
                  <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                    分类
                  </label>
                  <input
                    v-model="formCategory"
                    type="text"
                    :disabled="isReadOnlyBuiltin"
                    placeholder="事件研判"
                    class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px]"
                  />
                </div>
              </section>

              <section class="grid grid-cols-1 sm:grid-cols-12 gap-3">
                <div class="sm:col-span-5">
                  <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                    默认执行智能体 <span class="text-rose-500">*</span>
                  </label>
                  <select
                    v-model="formAgent"
                    :disabled="isReadOnlyBuiltin"
                    class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px]"
                  >
                    <option
                      v-for="p in enabledProfiles"
                      :key="p.name"
                      :value="p.name"
                    >
                      {{ p.display_name }} ({{ p.name }})
                    </option>
                    <option
                      v-if="!enabledProfiles.some((p) => p.name === formAgent)"
                      :value="formAgent"
                    >
                      {{ formAgent }}
                    </option>
                  </select>
                </div>
                <div class="sm:col-span-4">
                  <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                    预设标题表达式
                  </label>
                  <input
                    v-model="formTitle"
                    type="text"
                    :disabled="isReadOnlyBuiltin"
                    placeholder="事件研判 · {{event_name}}"
                    class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px]"
                  />
                </div>
                <div class="sm:col-span-3">
                  <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                    默认超时（秒）
                  </label>
                  <input
                    v-model.number="formTimeoutSec"
                    type="number"
                    min="5"
                    max="3600"
                    :disabled="isReadOnlyBuiltin"
                    class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px] tabular-nums"
                  />
                </div>
              </section>

              <div>
                <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                  适用场景说明
                </label>
                <input
                  v-model="formDescription"
                  type="text"
                  :disabled="isReadOnlyBuiltin"
                  class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px]"
                />
              </div>

              <div>
                <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                  预设目标 (Default Goal) <span class="text-rose-500">*</span>
                </label>
                <textarea
                  v-model="formGoal"
                  rows="3"
                  :disabled="isReadOnlyBuiltin"
                  placeholder="支持使用 {{var_name}} 占位变量..."
                  class="w-full px-2.5 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px] leading-relaxed"
                />
              </div>

              <div>
                <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                  预设执行边界 (Default Boundaries)
                </label>
                <textarea
                  v-model="formBoundaries"
                  rows="2"
                  :disabled="isReadOnlyBuiltin"
                  placeholder="例如：仅执行只读日志检索，严禁自动化变更动作..."
                  class="w-full px-2.5 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px] leading-relaxed"
                />
              </div>

              <!-- Variables Definition -->
              <section class="space-y-2 pt-1 border-t border-slate-200 dark:border-[#2a2f3c]">
                <div class="flex items-center justify-between gap-2">
                  <span class="text-[12px] font-medium text-slate-700 dark:text-slate-300">
                    预设变量声明 (<code v-pre class="font-mono">{{var}}</code>)
                  </span>
                  <div v-if="!isReadOnlyBuiltin" class="flex items-center gap-3 text-[12px]">
                    <button
                      type="button"
                      class="text-slate-600 dark:text-slate-300 hover:text-[#1476ff]"
                      @click="detectVariablesFromTexts"
                    >
                      从文本自动识别
                    </button>
                    <button
                      type="button"
                      class="inline-flex items-center gap-1 text-[#1476ff] hover:underline"
                      @click="addVariable"
                    >
                      <Plus class="w-3.5 h-3.5" />
                      新增变量
                    </button>
                  </div>
                </div>

                <div
                  v-if="formVariables.length === 0"
                  class="text-[12px] text-slate-400 py-2"
                >
                  未声明预设变量；在目标、边界或验收条件中写入 <code v-pre class="font-mono">{{var}}</code> 后点击「从文本自动识别」。
                </div>
                <div v-else class="space-y-2">
                  <div
                    v-for="(v, idx) in formVariables"
                    :key="idx"
                    class="grid grid-cols-12 gap-2 items-center"
                  >
                    <input
                      v-model="v.key"
                      type="text"
                      :disabled="isReadOnlyBuiltin"
                      placeholder="key (如 event_id)"
                      class="col-span-3 h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12px] font-mono"
                    />
                    <input
                      v-model="v.label"
                      type="text"
                      :disabled="isReadOnlyBuiltin"
                      placeholder="中文名称"
                      class="col-span-3 h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12px]"
                    />
                    <input
                      v-model="v.default_value"
                      type="text"
                      :disabled="isReadOnlyBuiltin"
                      placeholder="默认值（选填）"
                      class="col-span-3 h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12px]"
                    />
                    <label class="col-span-2 inline-flex items-center gap-1 text-[11.5px] text-slate-600 dark:text-slate-300">
                      <input v-model="v.required" type="checkbox" :disabled="isReadOnlyBuiltin" />
                      <span>必填</span>
                    </label>
                    <button
                      v-if="!isReadOnlyBuiltin"
                      type="button"
                      class="col-span-1 h-8 flex items-center justify-center text-slate-400 hover:text-rose-500"
                      @click="removeVariable(idx)"
                    >
                      <Trash2 class="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </section>

              <!-- Criteria -->
              <section class="space-y-2 pt-1 border-t border-slate-200 dark:border-[#2a2f3c]">
                <div class="flex items-center justify-between">
                  <label class="text-[12px] font-medium text-slate-700 dark:text-slate-300">
                    预设验收条件（选填，不填不强制注入）
                  </label>
                  <button
                    v-if="!isReadOnlyBuiltin"
                    type="button"
                    class="inline-flex items-center gap-1 text-[12px] text-[#1476ff] hover:underline"
                    @click="addCriterion"
                  >
                    <Plus class="w-3.5 h-3.5" />
                    新增条件
                  </button>
                </div>
                <div class="space-y-1.5">
                  <div
                    v-for="(item, idx) in formCriteria"
                    :key="idx"
                    class="flex items-center gap-2"
                  >
                    <span class="w-7 text-right text-[11.5px] font-mono text-slate-400 shrink-0 tabular-nums">
                      {{ item.id || `c${idx + 1}` }}
                    </span>
                    <input
                      v-model="item.title"
                      type="text"
                      :disabled="isReadOnlyBuiltin"
                      placeholder="填写验收条件..."
                      class="flex-1 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12.5px]"
                    />
                    <button
                      v-if="!isReadOnlyBuiltin"
                      type="button"
                      class="w-7 h-7 rounded flex items-center justify-center text-slate-400 hover:text-rose-500"
                      @click="removeCriterion(idx)"
                    >
                      <Trash2 class="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </section>

              <!-- Output Schema -->
              <section class="pt-1 border-t border-slate-200 dark:border-[#2a2f3c]">
                <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                  预设输出 JSON Schema（选填）
                </label>
                <textarea
                  v-model="formSchemaText"
                  rows="3"
                  :disabled="isReadOnlyBuiltin"
                  placeholder='{"type":"object","required":["verdict","summary"]}'
                  class="w-full px-2.5 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] disabled:bg-slate-50 dark:disabled:bg-[#151821] text-[12px] font-mono"
                />
              </section>
            </div>

            <!-- Footer -->
            <div
              class="h-14 shrink-0 px-5 border-t border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] flex items-center justify-between gap-3"
            >
              <div>
                <button
                  v-if="!isCreatingNew && activeTemplate && !activeTemplate.is_builtin"
                  type="button"
                  :disabled="deleting || saving"
                  class="h-8 px-3 rounded-md border border-rose-200 dark:border-rose-900/60 text-[12px] text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 inline-flex items-center gap-1.5"
                  @click="handleDelete"
                >
                  <Loader2 v-if="deleting" class="w-3.5 h-3.5 animate-spin" />
                  <Trash2 v-else class="w-3.5 h-3.5" />
                  <span>删除模板</span>
                </button>
              </div>
              <div class="flex items-center gap-2">
                <button
                  type="button"
                  class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12.5px] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#222733]"
                  @click="emit('close')"
                >
                  关闭
                </button>
                <button
                  v-if="!isReadOnlyBuiltin"
                  type="button"
                  :disabled="saving"
                  class="h-8 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64db] disabled:opacity-50 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5"
                  @click="handleSave"
                >
                  <Loader2 v-if="saving" class="w-3.5 h-3.5 animate-spin" />
                  <span>{{ isCreatingNew ? '创建模板' : '保存模板修改' }}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </Teleport>
</template>
