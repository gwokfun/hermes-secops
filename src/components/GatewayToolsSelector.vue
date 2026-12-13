<script setup lang="ts">
import { computed, ref } from 'vue';
import { ChevronDown, ChevronRight, Search, Server } from 'lucide-vue-next';
import type { McpGatewayCatalogPayload, McpGatewayToolItem } from '../types';

const props = defineProps<{
  catalog: McpGatewayCatalogPayload | null;
  modelValue: string[];
}>();

const emit = defineEmits<{
  (e: 'update:modelValue', value: string[]): void;
}>();

const search = ref<string>('');
const serviceFilter = ref<string>('all');
const zoneFilter = ref<string>('all');
const riskFilter = ref<string>('all');
const expandedServices = ref<Record<string, boolean>>({});

const selectedSet = computed(() => new Set(props.modelValue));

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

const networkZoneOptions = computed(() =>
  (props.catalog?.network_zones || []).map((z) => ({
    value: z.network_zone,
    label: networkZoneLabel(z.network_zone),
    count: z.count,
  }))
);

interface ServiceGroup {
  service_type: string;
  label: string;
  allTools: McpGatewayToolItem[];
  visibleTools: McpGatewayToolItem[];
  selectedCount: number;
}

const serviceGroups = computed<ServiceGroup[]>(() => {
  const allTools = props.catalog?.tools || [];
  const svcMeta = new Map(
    (props.catalog?.services || []).map((s) => [s.service_type, s])
  );

  const groupedAll = new Map<string, McpGatewayToolItem[]>();
  for (const t of allTools) {
    const arr = groupedAll.get(t.service_type) || [];
    arr.push(t);
    groupedAll.set(t.service_type, arr);
  }

  const q = search.value.trim().toLowerCase();
  const out: ServiceGroup[] = [];
  for (const stype of Array.from(groupedAll.keys()).sort()) {
    if (serviceFilter.value !== 'all' && stype !== serviceFilter.value) {
      continue;
    }
    const items = groupedAll.get(stype) || [];
    const visible = items.filter((t) => {
      if (zoneFilter.value !== 'all' && t.network_zone !== zoneFilter.value) {
        return false;
      }
      if (riskFilter.value !== 'all' && t.risk_level !== riskFilter.value) {
        return false;
      }
      if (q) {
        const hay = `${toolDisplayName(t)} ${t.name} ${t.service_type} ${t.service_label} ${networkZoneLabel(t.network_zone)} ${t.description}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    if (visible.length === 0) continue;
    const meta = svcMeta.get(stype);
    out.push({
      service_type: stype,
      label: meta?.label || items[0]?.service_label || stype.toUpperCase(),
      allTools: items,
      visibleTools: visible,
      selectedCount: items.filter((t) => selectedSet.value.has(t.name)).length,
    });
  }
  return out;
});

function isExpanded(stype: string, group: ServiceGroup): boolean {
  if (
    search.value.trim() ||
    serviceFilter.value !== 'all' ||
    zoneFilter.value !== 'all' ||
    riskFilter.value !== 'all'
  ) {
    return true;
  }
  if (expandedServices.value[stype] !== undefined) {
    return expandedServices.value[stype];
  }
  return group.selectedCount > 0;
}

function toggleExpand(stype: string, group: ServiceGroup) {
  expandedServices.value = {
    ...expandedServices.value,
    [stype]: !isExpanded(stype, group),
  };
}

function toggleTool(toolName: string) {
  const next = new Set(props.modelValue);
  if (next.has(toolName)) next.delete(toolName);
  else next.add(toolName);
  emit('update:modelValue', Array.from(next));
}

function toggleServiceGroup(group: ServiceGroup) {
  const next = new Set(props.modelValue);
  const targets = group.visibleTools.filter(t => t.agent_enabled !== false).map((t) => t.name);
  const allChecked = targets.every((n) => next.has(n));
  if (allChecked) {
    for (const n of targets) next.delete(n);
  } else {
    for (const n of targets) next.add(n);
  }
  emit('update:modelValue', Array.from(next));
}

function selectAllReadOnly() {
  const readOnlyNames = (props.catalog?.tools || [])
    .filter((t) => t.risk_level === 'low' && t.agent_enabled !== false)
    .map((t) => t.name);
  emit('update:modelValue', readOnlyNames);
}

function clearAll() {
  emit('update:modelValue', []);
}
</script>

<template>
  <div class="space-y-2.5">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <div class="text-[12.5px] font-medium text-slate-800 dark:text-slate-100">
        Gateway 工具授权
        <span class="ml-1 font-mono text-[11.5px] tabular-nums text-slate-500">
          已选 {{ modelValue.length }} / {{ catalog?.summary.total_tools || 0 }}
        </span>
      </div>
      <div class="flex items-center gap-2 text-[11.5px]">
        <button
          type="button"
          class="text-[#1476ff] hover:underline"
          @click="selectAllReadOnly"
        >
          全选低危只读
        </button>
        <span class="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
        <button
          type="button"
          class="text-slate-500 hover:text-slate-800 dark:hover:text-slate-200"
          @click="clearAll"
        >
          清空
        </button>
      </div>
    </div>

    <div
      v-if="!catalog || catalog.tools.length === 0"
      class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50 dark:bg-[#14171d] px-3.5 py-3 text-[12px] text-slate-400"
    >
      当前尚未同步到 Gateway 工具目录，请先在「工具库」执行刷新同步。
    </div>

    <template v-else>
      <!-- Search & Service / Network Zone / Risk Filters -->
      <div class="space-y-2">
        <div class="relative">
          <Search
            class="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
          />
          <input
            v-model="search"
            type="text"
            placeholder="搜索工具名（如 waf/getlogs）、服务类型或说明..."
            class="w-full h-8 pl-8 pr-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#14171d] text-[12px] focus:outline-none focus:border-[#1476ff]"
          />
        </div>

        <div class="flex flex-wrap items-center gap-2">
          <select
            v-model="serviceFilter"
            class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#14171d] text-[12px] text-slate-700 dark:text-slate-200"
          >
            <option value="all">全部服务类型</option>
            <option
              v-for="svc in catalog?.services || []"
              :key="svc.service_type"
              :value="svc.service_type"
            >
              {{ svc.label }} ({{ svc.service_type }})
            </option>
          </select>

          <select
            v-model="zoneFilter"
            class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#14171d] text-[12px] text-slate-700 dark:text-slate-200"
          >
            <option value="all">全部网络域</option>
            <option
              v-for="z in networkZoneOptions"
              :key="z.value"
              :value="z.value"
            >
              {{ z.label }} ({{ z.count }})
            </option>
          </select>

          <select
            v-model="riskFilter"
            class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#14171d] text-[12px] text-slate-700 dark:text-slate-200"
          >
            <option value="all">全部风险分级</option>
            <option value="low">低危只读</option>
            <option value="medium">中危</option>
            <option value="high">高危写操作</option>
          </select>
        </div>
      </div>

      <!-- Service-Type Collapsible Groups -->
      <div
        class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#252a36] max-h-80 overflow-y-auto bg-white dark:bg-[#14171d]"
      >
        <div
          v-if="serviceGroups.length === 0"
          class="p-4 text-center text-[12px] text-slate-400"
        >
          无匹配的网关工具
        </div>

        <div v-for="group in serviceGroups" :key="group.service_type">
          <!-- Service-Type Header Row (Supports Select-All by Service Type) -->
          <div
            class="px-3 py-2 flex items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-[#1c202a]"
          >
            <div class="flex items-center gap-2 min-w-0">
              <button
                type="button"
                class="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 p-0.5"
                :aria-label="`展开或折叠 ${group.label}`"
                @click="toggleExpand(group.service_type, group)"
              >
                <ChevronDown
                  v-if="isExpanded(group.service_type, group)"
                  class="w-3.5 h-3.5"
                />
                <ChevronRight v-else class="w-3.5 h-3.5" />
              </button>
              <input
                type="checkbox"
                class="rounded border-slate-300"
                :checked="
                  group.visibleTools.length > 0 &&
                  group.visibleTools.every((t) => selectedSet.has(t.name))
                "
                :indeterminate="
                  group.visibleTools.some((t) => selectedSet.has(t.name)) &&
                  !group.visibleTools.every((t) => selectedSet.has(t.name))
                "
                @change="toggleServiceGroup(group)"
              />
              <button
                type="button"
                class="flex items-center gap-1.5 min-w-0 text-left"
                @click="toggleExpand(group.service_type, group)"
              >
                <span class="text-[12.5px] font-medium text-slate-800 dark:text-slate-100 truncate">
                  {{ group.label }}
                </span>
                <span class="font-mono text-[11px] text-slate-400">
                  {{ group.service_type }}
                </span>
              </button>
            </div>

            <span class="font-mono text-[11px] tabular-nums text-slate-500 shrink-0">
              {{ group.selectedCount }} / {{ group.allTools.length }}
            </span>
          </div>

          <!-- Individual Tool Rows -->
          <div
            v-if="isExpanded(group.service_type, group)"
            class="pl-8 pr-3 pb-2 space-y-1 bg-slate-50/50 dark:bg-[#12151c]"
          >
            <label
              v-for="t in group.visibleTools"
              :key="t.name"
              :class="[
                'flex items-start gap-2.5 px-2.5 py-2 rounded-md border cursor-pointer transition-colors',
                selectedSet.has(t.name)
                  ? t.risk_level === 'high'
                    ? 'border-rose-300 dark:border-rose-800 bg-rose-50/50 dark:bg-rose-950/20'
                    : 'border-[#1476ff]/45 bg-[#1476ff]/5 dark:bg-[#3b8bff]/10'
                  : 'border-slate-200/80 dark:border-[#262b38] bg-white dark:bg-[#161922]',
              ]"
            >
              <input
                type="checkbox"
                class="mt-0.5 rounded border-slate-300"
                :disabled="t.agent_enabled === false && !selectedSet.has(t.name)"
                :checked="selectedSet.has(t.name)"
                @change="toggleTool(t.name)"
              />
              <div class="min-w-0 flex-1">
                <div class="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <Server class="w-3 h-3 text-[#1476ff] shrink-0" />
                  <span class="font-mono text-[12px] font-medium text-slate-900 dark:text-slate-100">
                    {{ toolDisplayName(t) }} <span v-if="t.agent_enabled === false">（已停用）</span>
                  </span>
                  <span class="text-[11px] text-slate-500 dark:text-slate-400">
                    所在网络：{{ networkZoneLabel(t.network_zone) }}
                  </span>
                  <span
                    v-if="t.risk_level === 'high'"
                    class="text-[11px] text-rose-600 dark:text-rose-400 font-medium"
                  >
                    高危
                  </span>
                </div>
                <p class="text-[11.5px] text-slate-500 dark:text-slate-400 mt-0.5 leading-snug">
                  {{ t.description }}
                </p>
              </div>
            </label>
          </div>
        </div>
      </div>

      <p class="text-[11.5px] text-slate-400">
        后端按角色授权下发工具，调用前再次校验。撤权立即阻止新调用，新增授权在下一回合生效。
      </p>
    </template>
  </div>
</template>
