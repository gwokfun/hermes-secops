<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  AlertTriangle,
  BookmarkPlus,
  Check,
  ChevronDown,
  ChevronRight,
  FileText,
  Loader2,
  Plus,
  Settings2,
  Trash2,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../../api/endpoints';
import type {
  ProfileItem,
  SingleTaskRunItem,
  SingleTaskTemplateItem,
} from '../../types';

const props = defineProps<{
  open: boolean;
  profiles: ProfileItem[];
  templates: SingleTaskTemplateItem[];
  initialTemplateId?: string | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'created', task: SingleTaskRunItem): void;
  (e: 'open-templates', templateId?: string): void;
  (e: 'templates-updated', items: SingleTaskTemplateItem[]): void;
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const mode = ref<'template' | 'custom'>('template');
const selectedTemplateId = ref<string>('tpl-single-incident-triage');
const varValues = ref<Record<string, string>>({});

const agent = ref<string>('incident-triage');
const title = ref<string>('');
const goal = ref<string>('');
const boundaries = ref<string>('');
const acceptanceCriteria = ref<Array<{ id: string; title: string }>>([]);
const timeoutSec = ref<number>(600);
const showAdvanced = ref<boolean>(false);
const idempotencyKey = ref<string>('');
const outputSchemaText = ref<string>('');

const submitting = ref(false);
const formError = ref('');

// Save as template box
const showSaveTemplateBox = ref(false);
const newTplName = ref('');
const newTplCategory = ref('事件研判');
const newTplDesc = ref('');
const savingTpl = ref(false);

const enabledProfiles = computed(() =>
  props.profiles.filter((p) => p.enabled)
);

const activeTemplate = computed<SingleTaskTemplateItem | null>(() => {
  if (mode.value !== 'template') return null;
  return (
    props.templates.find((t) => t.id === selectedTemplateId.value) ||
    props.templates[0] ||
    null
  );
});

function substituteSinglePass(text: string, vars: Record<string, string>): string {
  if (!text || !text.includes('{{')) return text;
  return text.replace(/\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,47})\s*\}\}/g, (full, key) =>
    vars[key] && vars[key].trim() ? vars[key].trim() : full
  );
}

function applyTemplate(tpl: SingleTaskTemplateItem | null) {
  if (!tpl) return;
  selectedTemplateId.value = tpl.id;
  agent.value = tpl.default_agent || enabledProfiles.value[0]?.name || 'incident-triage';
  timeoutSec.value = tpl.default_timeout_sec || 600;
  outputSchemaText.value =
    tpl.default_output_schema && Object.keys(tpl.default_output_schema).length > 0
      ? JSON.stringify(tpl.default_output_schema, null, 2)
      : '';

  const initVars: Record<string, string> = {};
  for (const v of tpl.variables || []) {
    initVars[v.key] = v.default_value || '';
  }
  varValues.value = initVars;
  syncRenderedFieldsFromTemplate(tpl, initVars);
}

function syncRenderedFieldsFromTemplate(
  tpl: SingleTaskTemplateItem | null,
  vars: Record<string, string>
) {
  if (!tpl) return;
  const effectiveVars = { ...vars };
  if (tpl.id === 'tpl-single-incident-triage') {
    const en = (effectiveVars.event_name || '').trim();
    const ei = (effectiveVars.event_id || '').trim();
    if (!en && ei) effectiveVars.event_name = `安全事件 ${ei}`;
    if (!ei && en) effectiveVars.event_id = '待补充编号';
  }
  title.value = substituteSinglePass(tpl.default_title || '', effectiveVars);
  goal.value = substituteSinglePass(tpl.default_goal || '', effectiveVars);
  boundaries.value = substituteSinglePass(tpl.default_boundaries || '', effectiveVars);
  acceptanceCriteria.value = (tpl.default_criteria || []).map((c, idx) => ({
    id: c.id || `c${idx + 1}`,
    title: substituteSinglePass(c.title || '', effectiveVars),
  }));
}

watch(
  () => props.open,
  (isOpen) => {
    if (!isOpen) return;
    formError.value = '';
    showSaveTemplateBox.value = false;
    showAdvanced.value = false;
    idempotencyKey.value = '';
    const requestedId = props.initialTemplateId;
    const found =
      (requestedId && props.templates.find((t) => t.id === requestedId)) ||
      props.templates.find((t) => t.id === 'tpl-single-incident-triage') ||
      props.templates[0] ||
      null;
    if (found) {
      mode.value = 'template';
      applyTemplate(found);
    } else {
      mode.value = 'custom';
      agent.value = enabledProfiles.value[0]?.name || 'incident-triage';
      title.value = '';
      goal.value = '';
      boundaries.value = '';
      acceptanceCriteria.value = [];
      timeoutSec.value = 600;
      outputSchemaText.value = '';
    }
  },
  { immediate: true }
);

function handleSelectTemplate(tpl: SingleTaskTemplateItem) {
  mode.value = 'template';
  applyTemplate(tpl);
}

function handleVarInput() {
  if (activeTemplate.value) {
    syncRenderedFieldsFromTemplate(activeTemplate.value, varValues.value);
  }
}

function addCriterion() {
  acceptanceCriteria.value.push({
    id: `c${acceptanceCriteria.value.length + 1}`,
    title: '',
  });
}

function removeCriterion(idx: number) {
  acceptanceCriteria.value.splice(idx, 1);
}

async function handleSaveAsTemplate() {
  formError.value = '';
  const name = newTplName.value.trim();
  if (!name) {
    formError.value = '请填写要保存的模板名称。';
    return;
  }
  if (!goal.value.trim()) {
    formError.value = '保存为模板前请填写任务目标。';
    return;
  }
  let schemaObj: Record<string, unknown> = {};
  if (outputSchemaText.value.trim()) {
    try {
      schemaObj = JSON.parse(outputSchemaText.value);
    } catch {
      formError.value = '高级参数中的输出 JSON Schema 不合法。';
      return;
    }
  }
  savingTpl.value = true;
  try {
    const res = await platformApi.createSingleTaskTemplate({
      name,
      category: newTplCategory.value.trim() || '自定义',
      description: newTplDesc.value.trim() || goal.value.trim().slice(0, 120),
      default_agent: agent.value,
      default_title: title.value.trim(),
      default_goal: goal.value.trim(),
      default_boundaries: boundaries.value.trim(),
      default_criteria: acceptanceCriteria.value
        .map((c, idx) => ({ id: c.id || `c${idx + 1}`, title: c.title.trim() }))
        .filter((c) => c.title),
      default_output_schema: schemaObj,
      default_timeout_sec: Math.max(5, Math.min(3600, Number(timeoutSec.value) || 600)),
    });
    const listRes = await platformApi.listSingleTaskTemplates();
    emit('templates-updated', listRes.items);
    selectedTemplateId.value = res.template.id;
    showSaveTemplateBox.value = false;
    emit('toast', `已保存为单次任务模板「${res.template.name}」`, 'success');
  } catch (err) {
    formError.value = err instanceof Error ? err.message : '保存模板失败';
  } finally {
    savingTpl.value = false;
  }
}

async function handleSubmit() {
  formError.value = '';
  if (!agent.value.trim()) {
    formError.value = '请选择执行智能体。';
    return;
  }

  if (mode.value === 'template' && activeTemplate.value) {
    if (activeTemplate.value.id === 'tpl-single-incident-triage') {
      const en = (varValues.value.event_name || '').trim();
      const ei = (varValues.value.event_id || '').trim();
      if (!en && !ei) {
        formError.value = '「事件研判」模板至少需要填写事件名称或事件编号之一。';
        return;
      }
    } else {
      for (const v of activeTemplate.value.variables || []) {
        const val = (varValues.value[v.key] || v.default_value || '').trim();
        if (v.required && !val) {
          formError.value = `请填写预设必填变量「${v.label || v.key}」。`;
          return;
        }
      }
    }
  }

  if (!goal.value.trim()) {
    formError.value = '请填写任务目标（必填）。';
    return;
  }

  let parsedSchema: Record<string, unknown> | undefined;
  if (outputSchemaText.value.trim()) {
    try {
      const obj = JSON.parse(outputSchemaText.value);
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        throw new Error('invalid');
      }
      parsedSchema = obj as Record<string, unknown>;
    } catch {
      formError.value = '输出 JSON Schema 必须为合法 JSON 对象。';
      return;
    }
  }

  const cleanedVars: Record<string, string> = {};
  for (const [k, v] of Object.entries(varValues.value)) {
    const trimmed = (v || '').trim();
    if (trimmed) cleanedVars[k] = trimmed;
  }

  submitting.value = true;
  try {
    const res = await platformApi.submitSingleTask({
      agent: agent.value.trim(),
      title: title.value.trim(),
      goal: goal.value.trim(),
      boundaries: boundaries.value.trim(),
      acceptance_criteria: acceptanceCriteria.value
        .map((c, idx) => ({ id: c.id || `c${idx + 1}`, title: c.title.trim() }))
        .filter((c) => c.title.length > 0),
      template_id: mode.value === 'template' ? activeTemplate.value?.id : null,
      variables: mode.value === 'template' ? cleanedVars : {},
      output_schema: parsedSchema,
      idempotency_key: idempotencyKey.value.trim() || undefined,
      timeout_sec: Math.max(5, Math.min(3600, Number(timeoutSec.value) || 600)),
    });
    emit('toast', '单次任务已提交到 Agno 队列', 'success');
    emit('created', res.task);
  } catch (err) {
    formError.value = err instanceof Error ? err.message : '提交单次任务失败';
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
        class="w-full max-w-[620px] h-full bg-white dark:bg-[#181b22] border-l border-slate-200 dark:border-[#2a2f3c] flex flex-col shadow-xl"
      >
        <!-- Header -->
        <div
          class="h-14 shrink-0 px-5 border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-3"
        >
          <div class="min-w-0">
            <h2 class="text-[15px] font-semibold text-slate-900 dark:text-slate-100 truncate">
              新建单次任务
            </h2>
            <p class="text-[11.5px] text-slate-500 dark:text-slate-400">
              单智能体 Agno 单次执行 · 支持模板变量替换与并发排队（默认超时 600s）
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

        <!-- Body -->
        <div class="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-5">
          <div
            v-if="formError"
            class="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800/60 text-[12.5px] text-rose-700 dark:text-rose-300 flex items-start gap-2"
          >
            <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
            <span>{{ formError }}</span>
          </div>

          <!-- Mode Switcher & Template Picker -->
          <section
            class="p-3.5 rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] space-y-3"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-1 p-0.5 rounded-md bg-slate-200/70 dark:bg-[#20242e]">
                <button
                  type="button"
                  :class="[
                    'h-7 px-3 rounded text-[12px] font-medium transition-colors whitespace-nowrap',
                    mode === 'template'
                      ? 'bg-white dark:bg-[#181b22] text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
                  ]"
                  @click="mode = 'template'"
                >
                  从模板创建
                </button>
                <button
                  type="button"
                  :class="[
                    'h-7 px-3 rounded text-[12px] font-medium transition-colors whitespace-nowrap',
                    mode === 'custom'
                      ? 'bg-white dark:bg-[#181b22] text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
                  ]"
                  @click="mode = 'custom'"
                >
                  自由配置
                </button>
              </div>

              <button
                type="button"
                class="text-[11.5px] text-[#1476ff] hover:underline inline-flex items-center gap-1 whitespace-nowrap"
                @click="emit('open-templates', selectedTemplateId)"
              >
                <Settings2 class="w-3.5 h-3.5" />
                <span>管理模板库 ({{ templates.length }})</span>
              </button>
            </div>

            <template v-if="mode === 'template'">
              <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <button
                  v-for="tpl in templates"
                  :key="tpl.id"
                  type="button"
                  :class="[
                    'p-2.5 rounded-md border text-left transition-colors flex flex-col justify-between gap-1',
                    selectedTemplateId === tpl.id
                      ? 'bg-white dark:bg-[#1d222e] border-[#1476ff] text-slate-900 dark:text-slate-100'
                      : 'bg-white/70 dark:bg-[#181b22] border-slate-200/80 dark:border-[#2a2f3c] hover:border-slate-300 text-slate-700 dark:text-slate-300',
                  ]"
                  @click="handleSelectTemplate(tpl)"
                >
                  <div class="flex items-center justify-between gap-1">
                    <span class="text-[12.5px] font-medium truncate">{{ tpl.name }}</span>
                    <Check
                      v-if="selectedTemplateId === tpl.id"
                      class="w-3.5 h-3.5 text-[#1476ff] shrink-0"
                    />
                  </div>
                  <div class="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums truncate">
                    {{ tpl.category }} · {{ tpl.variables.length }} 变量
                  </div>
                </button>
              </div>

              <!-- Dynamic Template Variables -->
              <div
                v-if="activeTemplate && activeTemplate.variables.length > 0"
                class="pt-2 border-t border-slate-200/80 dark:border-[#2a2f3c] space-y-2.5"
              >
                <div class="flex items-center gap-1.5 text-[12px] font-medium text-slate-700 dark:text-slate-200">
                  <FileText class="w-3.5 h-3.5 text-[#1476ff]" />
                  <span>
                    预设变量替换
                    <span
                      v-if="activeTemplate.id === 'tpl-single-incident-triage'"
                      class="text-[11px] font-normal text-slate-500 ml-1"
                    >
                      （事件名称与事件编号二选一或同时填写即可触发完整研判）
                    </span>
                  </span>
                </div>
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div v-for="v in activeTemplate.variables" :key="v.key">
                    <label class="block text-[11.5px] text-slate-600 dark:text-slate-300 mb-1">
                      {{ v.label }}
                      <span class="font-mono text-slate-400 ml-1">{{ v.key }}</span>
                      <span v-if="v.required" class="text-rose-500 ml-0.5">*</span>
                    </label>
                    <input
                      v-model="varValues[v.key]"
                      type="text"
                      :placeholder="v.placeholder || `请输入 ${v.key}`"
                      class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
                      @input="handleVarInput"
                    />
                  </div>
                </div>
              </div>
            </template>
          </section>

          <!-- Agent + Timeout -->
          <section class="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div class="sm:col-span-2">
              <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                执行智能体 <span class="text-rose-500">*</span>
              </label>
              <select
                v-model="agent"
                class="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[13px]"
              >
                <option
                  v-for="p in enabledProfiles"
                  :key="p.name"
                  :value="p.name"
                >
                  {{ p.display_name }} ({{ p.name }}) · 并发 {{ p.task_concurrency_limit }}
                </option>
                <option
                  v-if="!enabledProfiles.some((p) => p.name === agent)"
                  :value="agent"
                >
                  {{ agent }}
                </option>
              </select>
            </div>
            <div>
              <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
                超时时间（秒）
              </label>
              <input
                v-model.number="timeoutSec"
                type="number"
                min="5"
                max="3600"
                step="30"
                class="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[13px] tabular-nums"
              />
            </div>
          </section>

          <!-- Title -->
          <div>
            <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
              任务标题（选填，留空自动按目标生成）
            </label>
            <input
              v-model="title"
              type="text"
              maxlength="120"
              placeholder="例如：事件研判 · INC-2026-0418"
              class="w-full h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[13px] focus:outline-none focus:border-[#1476ff]"
            />
          </div>

          <!-- Goal -->
          <div>
            <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
              任务目标 <span class="text-rose-500">*</span>
            </label>
            <textarea
              v-model="goal"
              rows="3"
              placeholder="明确智能体本次单次执行要回答或产出的核心目标..."
              class="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[13px] leading-relaxed focus:outline-none focus:border-[#1476ff]"
            />
          </div>

          <!-- Boundaries -->
          <div>
            <label class="block text-[12px] font-medium text-slate-700 dark:text-slate-300 mb-1">
              执行边界与约束（选填）
            </label>
            <textarea
              v-model="boundaries"
              rows="2"
              placeholder="例如：仅执行只读日志检索，严禁对线上主机或策略执行变更操作..."
              class="w-full px-3 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] leading-relaxed focus:outline-none focus:border-[#1476ff]"
            />
          </div>

          <!-- Acceptance Criteria -->
          <section class="space-y-2">
            <div class="flex items-center justify-between">
              <label class="text-[12px] font-medium text-slate-700 dark:text-slate-300">
                验收条件清单（选填）
              </label>
              <button
                type="button"
                class="inline-flex items-center gap-1 text-[12px] text-[#1476ff] hover:underline"
                @click="addCriterion"
              >
                <Plus class="w-3.5 h-3.5" />
                新增条件
              </button>
            </div>
            <div v-if="acceptanceCriteria.length === 0" class="text-[12px] text-slate-400">
              未设置特定验收条件，可点击「新增条件」补充。
            </div>
            <div v-else class="space-y-1.5">
              <div
                v-for="(c, idx) in acceptanceCriteria"
                :key="idx"
                class="flex items-center gap-2"
              >
                <span class="w-7 text-right text-[11.5px] font-mono text-slate-400 tabular-nums shrink-0">
                  {{ c.id || `c${idx + 1}` }}
                </span>
                <input
                  v-model="c.title"
                  type="text"
                  placeholder="填写可核验的验收条件..."
                  class="flex-1 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px]"
                />
                <button
                  type="button"
                  class="w-7 h-7 rounded flex items-center justify-center text-slate-400 hover:text-rose-500"
                  @click="removeCriterion(idx)"
                >
                  <Trash2 class="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </section>

          <!-- Collapsible Advanced Debug Options (merged from legacy TaskDebugView) -->
          <section class="pt-1 border-t border-slate-200 dark:border-[#2a2f3c]">
            <button
              type="button"
              class="inline-flex items-center gap-1.5 text-[12px] font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100"
              @click="showAdvanced = !showAdvanced"
            >
              <ChevronDown v-if="showAdvanced" class="w-3.5 h-3.5" />
              <ChevronRight v-else class="w-3.5 h-3.5" />
              <span>高级调试选项（幂等键 / 结构化输出 JSON Schema）</span>
            </button>

            <div v-if="showAdvanced" class="mt-3 space-y-3">
              <div>
                <label class="block text-[11.5px] text-slate-500 mb-1">
                  幂等键 Idempotency Key（选填，留空自动生成）
                </label>
                <input
                  v-model="idempotencyKey"
                  type="text"
                  placeholder="例如：alert-20260418-001"
                  class="w-full h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px] font-mono"
                />
              </div>
              <div>
                <label class="block text-[11.5px] text-slate-500 mb-1">
                  输出 JSON Schema（选填，配置后将严格校验结构化 JSON 输出）
                </label>
                <textarea
                  v-model="outputSchemaText"
                  rows="3"
                  placeholder='{"type":"object","required":["verdict","summary"]}'
                  class="w-full px-2.5 py-2 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px] font-mono"
                />
              </div>
            </div>
          </section>

          <!-- Save as template box -->
          <section
            v-if="showSaveTemplateBox"
            class="p-3.5 rounded-lg border border-[#1476ff]/40 bg-[#1476ff]/5 dark:bg-[#1476ff]/10 space-y-2.5"
          >
            <div class="flex items-center justify-between">
              <span class="text-[12.5px] font-medium text-slate-900 dark:text-slate-100">
                将当前配置另存为单次任务模板
              </span>
              <button
                type="button"
                class="text-[11.5px] text-slate-400 hover:text-slate-600"
                @click="showSaveTemplateBox = false"
              >
                收起
              </button>
            </div>
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                v-model="newTplName"
                type="text"
                placeholder="模板名称（必填）..."
                class="sm:col-span-2 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px]"
              />
              <input
                v-model="newTplCategory"
                type="text"
                placeholder="分类"
                class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px]"
              />
            </div>
            <div class="flex items-center gap-2">
              <input
                v-model="newTplDesc"
                type="text"
                placeholder="选填：适用场景说明..."
                class="flex-1 h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px]"
              />
              <button
                type="button"
                :disabled="savingTpl"
                class="h-8 px-3 rounded-md bg-[#1476ff] hover:bg-[#0f64db] disabled:opacity-50 text-white text-[12px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap"
                @click="handleSaveAsTemplate"
              >
                <Loader2 v-if="savingTpl" class="w-3.5 h-3.5 animate-spin" />
                <span>确认保存</span>
              </button>
            </div>
          </section>
        </div>

        <!-- Footer -->
        <div
          class="h-14 shrink-0 px-5 border-t border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] flex items-center justify-between gap-3"
        >
          <button
            type="button"
            class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-white dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-300 inline-flex items-center gap-1.5 whitespace-nowrap"
            @click="showSaveTemplateBox = !showSaveTemplateBox"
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
              :disabled="submitting"
              class="h-8 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64db] disabled:opacity-50 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5"
              @click="handleSubmit"
            >
              <Loader2 v-if="submitting" class="w-3.5 h-3.5 animate-spin" />
              <span>{{ submitting ? '正在提交...' : '提交并执行' }}</span>
            </button>
          </div>
        </div>
      </aside>
    </div>
  </Teleport>
</template>
