<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Play,
  Server,
  ShieldAlert,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../api/endpoints';
import type {
  McpGatewayTestResult,
  McpGatewayToolItem,
  PlatformUser,
  ProfileItem,
} from '../types';

const props = defineProps<{
  tool: McpGatewayToolItem | null;
  profiles: ProfileItem[];
  userRole?: PlatformUser['role'];
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'toggle-access', tool: McpGatewayToolItem): void;
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const argsJsonText = ref('{}');
const confirmHighRisk = ref(false);
const testing = ref(false);
const testResult = ref<McpGatewayTestResult | null>(null);
const testError = ref<string | null>(null);

const isPlatformAdmin = computed(() => props.userRole === 'platform_admin');

interface SchemaFieldRow {
  name: string;
  type: string;
  required: boolean;
  description: string;
  defaultVal: string;
}

const schemaFields = computed<SchemaFieldRow[]>(() => {
  const schema = props.tool?.input_schema;
  if (!schema || typeof schema !== 'object') return [];
  const rawProps = (schema as Record<string, unknown>).properties;
  if (!rawProps || typeof rawProps !== 'object') return [];
  const requiredList = Array.isArray((schema as Record<string, unknown>).required)
    ? ((schema as Record<string, unknown>).required as unknown[]).map((v) => String(v))
    : [];
  const requiredSet = new Set(requiredList);
  return Object.entries(rawProps as Record<string, unknown>).map(([key, rawDef]) => {
    const def = (rawDef && typeof rawDef === 'object'
      ? rawDef
      : {}) as Record<string, unknown>;
    const enumVals = Array.isArray(def.enum) ? def.enum.map(String).join(' | ') : '';
    const baseType = String(def.type || 'any');
    return {
      name: key,
      type: enumVals ? `${baseType} (${enumVals})` : baseType,
      required: requiredSet.has(key),
      description: String(def.description || '—'),
      defaultVal:
        def.default !== undefined ? JSON.stringify(def.default) : '—',
    };
  });
});

const authorizedProfileObjects = computed(() => {
  if (!props.tool) return [];
  const bySlug = new Map(props.profiles.map((p) => [p.name, p]));
  return props.tool.authorized_profiles.map((slug) => ({
    slug,
    displayName: bySlug.get(slug)?.display_name || slug,
    tier: bySlug.get(slug)?.tier || 'on_demand',
  }));
});

function buildSampleArgs(tool: McpGatewayToolItem): string {
  const schema = tool.input_schema;
  if (!schema || typeof schema !== 'object') return '{}';
  const rawProps = (schema as Record<string, unknown>).properties;
  if (!rawProps || typeof rawProps !== 'object') return '{}';
  const requiredList = Array.isArray((schema as Record<string, unknown>).required)
    ? new Set(((schema as Record<string, unknown>).required as unknown[]).map(String))
    : new Set<string>();
  const sample: Record<string, unknown> = {};
  for (const [key, rawDef] of Object.entries(rawProps as Record<string, unknown>)) {
    const def = (rawDef && typeof rawDef === 'object'
      ? rawDef
      : {}) as Record<string, unknown>;
    if (def.default !== undefined) {
      sample[key] = def.default;
      continue;
    }
    if (!requiredList.has(key)) continue;
    const t = String(def.type || 'string');
    if (Array.isArray(def.enum) && def.enum.length > 0) {
      sample[key] = def.enum[0];
    } else if (t === 'integer' || t === 'number') {
      sample[key] = 20;
    } else if (t === 'boolean') {
      sample[key] = false;
    } else if (t === 'array') {
      sample[key] = [];
    } else if (key.includes('ip')) {
      sample[key] = '198.51.100.24';
    } else if (key.includes('domain')) {
      sample[key] = 'api.corp-example.com';
    } else if (key.includes('host')) {
      sample[key] = 'web-prod-01';
    } else if (key.includes('alert')) {
      sample[key] = 'ALT-2026-90421';
    } else if (key.includes('ioc') || key.includes('indicator')) {
      sample[key] = '185.220.101.44';
    } else {
      sample[key] = 'sample-value';
    }
  }
  return JSON.stringify(sample, null, 2);
}

watch(
  () => props.tool,
  (t) => {
    testResult.value = null;
    testError.value = null;
    confirmHighRisk.value = false;
    argsJsonText.value = t ? buildSampleArgs(t) : '{}';
  },
  { immediate: true }
);

function networkZoneLabel(zone?: string): string {
  const key = (zone || 'intranet').trim().toLowerCase();
  if (key === 'intranet' || key === 'local' || key === 'internal' || key === 'in-net') {
    return '本网';
  }
  if (key === 'out-net') return '外网';
  if (key === 'dmz') return '专网';
  if (key === 'cloud') return '云上 VPC';
  if (key === 'branch') return '分支网段';
  return zone || '本网';
}

function toolDisplayName(tool: McpGatewayToolItem): string {
  return `${tool.service_type}/${tool.function_name}`;
}

function riskLabel(risk: McpGatewayToolItem['risk_level']): string {
  if (risk === 'high') return '高危写操作';
  if (risk === 'medium') return '中危';
  return '低危只读';
}

function riskTextClass(risk: McpGatewayToolItem['risk_level']): string {
  if (risk === 'high') return 'text-rose-600 dark:text-rose-400 font-semibold';
  if (risk === 'medium') return 'text-amber-600 dark:text-amber-400 font-medium';
  return 'text-emerald-600 dark:text-emerald-400';
}

const formattedOutput = computed(() => {
  if (!testResult.value) return '';
  if (testResult.value.output_json !== null && testResult.value.output_json !== undefined) {
    try {
      return JSON.stringify(testResult.value.output_json, null, 2);
    } catch {
      return testResult.value.output_text;
    }
  }
  return testResult.value.output_text;
});

async function runToolTest() {
  if (!props.tool) return;
  if (props.tool.risk_level === 'high' && !confirmHighRisk.value) {
    testError.value = '请先勾选高危工具测试确认项后再发起调用';
    return;
  }
  let parsedArgs: Record<string, unknown> = {};
  try {
    const raw = JSON.parse(argsJsonText.value || '{}');
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      testError.value = '参数必须是合法的 JSON 对象（例如 {"limit": 10}）';
      return;
    }
    parsedArgs = raw as Record<string, unknown>;
  } catch (err) {
    testError.value = `JSON 格式错误：${err instanceof Error ? err.message : String(err)}`;
    return;
  }

  testing.value = true;
  testError.value = null;
  testResult.value = null;
  try {
    const res = await platformApi.testMcpGatewayTool({
      tool_name: props.tool.name,
      arguments: parsedArgs,
      confirm_high_risk: props.tool.risk_level === 'high' ? confirmHighRisk.value : false,
    });
    testResult.value = res;
    emit(
      'toast',
      `工具 ${toolDisplayName(props.tool)} 调用${res.ok ? '成功' : '返回错误'} (${res.latency_ms}ms)`,
      res.ok ? 'success' : 'warn'
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : '测试调用失败';
    testError.value = msg;
    emit('toast', msg, 'warn');
  } finally {
    testing.value = false;
  }
}
</script>

<template>
  <div
    v-if="tool"
    class="fixed inset-0 z-50 bg-slate-900/45 flex justify-end"
    @click.self="emit('close')"
  >
    <aside
      class="w-full max-w-2xl h-full bg-white dark:bg-[#181b22] border-l border-slate-200 dark:border-[#2a2f3c] flex flex-col overflow-hidden shadow-2xl"
    >
      <!-- Drawer Header -->
      <div
        class="px-5 py-4 border-b border-slate-200 dark:border-[#2a2f3c] flex items-start justify-between gap-3 shrink-0"
      >
        <div class="min-w-0 space-y-1">
          <div class="flex items-center gap-2 min-w-0">
            <Server class="w-4 h-4 text-[#1476ff] shrink-0" />
            <h2 class="font-mono text-[15px] font-semibold text-slate-900 dark:text-slate-100 truncate">
              {{ toolDisplayName(tool) }}
            </h2>
          </div>
          <div class="text-[12px] text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-0.5">
            <span>{{ tool.service_label }}</span>
            <span aria-hidden="true">·</span>
            <span class="text-slate-600 dark:text-slate-300">
              所在网络：{{ networkZoneLabel(tool.network_zone) }}
            </span>
            <span aria-hidden="true">·</span>
            <span :class="riskTextClass(tool.risk_level)">
              {{ riskLabel(tool.risk_level) }}
            </span>
          </div>
        </div>

        <button v-if="isPlatformAdmin && tool.agent_enabled !== undefined"
          type="button" class="shrink-0 rounded-lg border px-3 py-1.5 text-xs"
          @click="emit('toggle-access', tool)">
          {{ tool.agent_enabled ? '停用智能体调用' : '恢复智能体调用' }}
        </button>
        <button
          type="button"
          class="w-8 h-8 rounded-md flex items-center justify-center text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#232836] shrink-0"
          aria-label="关闭详情抽屉"
          @click="emit('close')"
        >
          <X class="w-4 h-4" />
        </button>
      </div>

      <!-- Drawer Scrollable Content -->
      <div class="flex-1 overflow-y-auto px-5 py-4 space-y-5 text-[13px]">
        <!-- Description -->
        <section class="space-y-1.5">
          <div class="text-[11.5px] font-medium text-slate-500 dark:text-slate-400">
            能力说明
          </div>
          <p class="text-slate-800 dark:text-slate-200 leading-relaxed">
            {{ tool.description || '该工具由内部 Gateway 统一注册暴露。' }}
          </p>
        </section>

        <!-- Parameters Schema Table -->
        <section class="space-y-2">
          <div class="flex items-center justify-between">
            <h3 class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-200">
              入参定义（JSON Schema）
            </h3>
            <span class="text-[11.5px] font-mono tabular-nums text-slate-400">
              {{ schemaFields.length }} 项参数
            </span>
          </div>

          <div
            v-if="schemaFields.length === 0"
            class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] px-4 py-3 text-[12px] text-slate-400"
          >
            该工具无需入参或未声明结构化参数。
          </div>

          <div
            v-else
            class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
          >
            <table class="w-full text-left border-collapse text-[12px]">
              <thead class="bg-slate-50 dark:bg-[#14171d] text-slate-500 dark:text-slate-400 border-b border-slate-200 dark:border-[#2a2f3c]">
                <tr>
                  <th class="px-3 py-2 font-medium">参数名</th>
                  <th class="px-3 py-2 font-medium">类型</th>
                  <th class="px-3 py-2 font-medium">必填</th>
                  <th class="px-3 py-2 font-medium">说明 / 默认值</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-slate-100 dark:divide-[#252a36]">
                <tr v-for="field in schemaFields" :key="field.name">
                  <td class="px-3 py-2 font-mono font-medium text-slate-900 dark:text-slate-100 align-top">
                    {{ field.name }}
                  </td>
                  <td class="px-3 py-2 font-mono text-slate-600 dark:text-slate-300 align-top">
                    {{ field.type }}
                  </td>
                  <td class="px-3 py-2 align-top whitespace-nowrap">
                    <span
                      :class="
                        field.required
                          ? 'text-rose-600 dark:text-rose-400 font-medium'
                          : 'text-slate-400'
                      "
                    >
                      {{ field.required ? '必填' : '可选' }}
                    </span>
                  </td>
                  <td class="px-3 py-2 text-slate-600 dark:text-slate-300 align-top">
                    <div>{{ field.description }}</div>
                    <div
                      v-if="field.defaultVal !== '—'"
                      class="text-[11px] font-mono text-slate-400 mt-0.5"
                    >
                      默认：{{ field.defaultVal }}
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <!-- Authorized Profiles -->
        <section class="space-y-2">
          <div class="flex items-center justify-between">
            <h3 class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-200">
              已授权智能体 Profile
            </h3>
            <span class="text-[11.5px] font-mono tabular-nums text-slate-400">
              {{ authorizedProfileObjects.length }} 个
            </span>
          </div>

          <div
            v-if="authorizedProfileObjects.length === 0"
            class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] px-4 py-3 text-[12px] text-slate-400"
          >
            当前暂无智能体获得该工具授权。可前往「智能体 → 配置能力」按服务类型或具体工具粒度勾选授权。
          </div>

          <div
            v-else
            class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#252a36]"
          >
            <div
              v-for="p in authorizedProfileObjects"
              :key="p.slug"
              class="px-3.5 py-2.5 flex items-center justify-between text-[12.5px]"
            >
              <div class="flex items-center gap-2 min-w-0">
                <Bot class="w-3.5 h-3.5 text-[#1476ff] shrink-0" />
                <span class="font-medium text-slate-800 dark:text-slate-100 truncate">
                  {{ p.displayName }}
                </span>
                <span class="font-mono text-[11.5px] text-slate-400">
                  {{ p.slug }}
                </span>
              </div>
              <span class="text-[11.5px] text-slate-500 dark:text-slate-400 shrink-0">
                {{ p.tier === 'resident' ? '常驻' : '按需' }}
              </span>
            </div>
          </div>
        </section>

        <!-- Admin-Only Tool Test Invocation -->
        <section class="space-y-2.5 pt-2 border-t border-slate-200 dark:border-[#2a2f3c]">
          <div class="flex items-center justify-between">
            <h3 class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-200">
              连通性与单次调用测试
            </h3>
            <span class="text-[11.5px] text-slate-400">
              仅平台管理员可发起 · 自动记录管理审计
            </span>
          </div>

          <div
            v-if="!isPlatformAdmin"
            class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50 dark:bg-[#14171d] px-4 py-3 text-[12px] text-slate-500 dark:text-slate-400"
          >
            当前账号角色（{{ userRole || 'unknown' }}）仅支持只读浏览工具目录；如需在线调试网关工具，请联系平台管理员（platform_admin）。
          </div>

          <template v-else>
            <div
              v-if="tool.risk_level === 'high'"
              class="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50/70 dark:bg-rose-950/30 px-3.5 py-2.5 space-y-2 text-[12px] text-rose-800 dark:text-rose-200"
            >
              <div class="flex items-center gap-1.5 font-medium">
                <ShieldAlert class="w-4 h-4 shrink-0" />
                <span>高危写操作工具：测试调用会直接转发至内部 Gateway 执行</span>
              </div>
              <label class="flex items-center gap-2 cursor-pointer select-none">
                <input
                  v-model="confirmHighRisk"
                  type="checkbox"
                  class="rounded border-rose-400"
                />
                <span>我已确认参数安全，知晓本次调用将触发高危审计记录</span>
              </label>
            </div>

            <div>
              <label class="block text-[11.5px] text-slate-500 dark:text-slate-400 mb-1">
                调用参数（JSON）
              </label>
              <textarea
                v-model="argsJsonText"
                rows="5"
                spellcheck="false"
                class="w-full rounded-lg border border-slate-300 dark:border-[#343b4d] bg-slate-50 dark:bg-[#12151c] px-3 py-2 font-mono text-[12px] text-slate-900 dark:text-slate-100 focus:outline-none focus:border-[#1476ff]"
              />
            </div>

            <div class="flex items-center justify-between gap-2">
              <button
                type="button"
                class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12px] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#232836]"
                @click="argsJsonText = buildSampleArgs(tool)"
              >
                重置示例参数
              </button>
              <button
                type="button"
                :disabled="testing || (tool.risk_level === 'high' && !confirmHighRisk)"
                class="h-8 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] disabled:opacity-50 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5"
                @click="runToolTest"
              >
                <Play class="w-3.5 h-3.5" />
                {{ testing ? '调用中...' : '发送测试调用' }}
              </button>
            </div>

            <div
              v-if="testError"
              class="rounded-lg border border-rose-200 dark:border-rose-900/60 bg-rose-50 dark:bg-rose-950/30 px-3.5 py-2.5 text-[12px] text-rose-700 dark:text-rose-300 flex items-start gap-2"
            >
              <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
              <span class="break-all">{{ testError }}</span>
            </div>

            <div
              v-if="testResult"
              class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
            >
              <div
                class="px-3.5 py-2 bg-slate-50 dark:bg-[#14171d] border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between text-[12px]"
              >
                <span
                  :class="
                    testResult.ok
                      ? 'inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium'
                      : 'inline-flex items-center gap-1 text-rose-600 dark:text-rose-400 font-medium'
                  "
                >
                  <CheckCircle2 v-if="testResult.ok" class="w-3.5 h-3.5" />
                  <AlertTriangle v-else class="w-3.5 h-3.5" />
                  {{ testResult.ok ? '调用成功' : '网关返回错误' }}
                </span>
                <span class="font-mono tabular-nums text-slate-500">
                  耗时 {{ testResult.latency_ms }} ms
                </span>
              </div>
              <pre
                class="p-3.5 bg-[#0f131a] text-slate-100 font-mono text-[11.5px] overflow-x-auto max-h-72 leading-relaxed"
              >{{ formattedOutput }}</pre>
            </div>
          </template>
        </section>
      </div>
    </aside>
  </div>
</template>
