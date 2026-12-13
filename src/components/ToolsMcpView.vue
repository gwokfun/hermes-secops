<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Copy,
  LayoutGrid,
  List,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  Trash2,
  Wifi,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../api/endpoints';
import type {
  McpGatewayCatalogPayload,
  McpGatewayServiceSummary,
  McpGatewayToolItem,
  McpServerItem,
  PlatformUser,
  ProfileItem,
  ToolsetMetadataItem,
} from '../types';
import GatewayToolDetailDrawer from './GatewayToolDetailDrawer.vue';

const props = defineProps<{
  userRole?: PlatformUser['role'];
}>();

const emit = defineEmits<{
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const activeTab = ref<'gateway' | 'mcp' | 'builtin'>('gateway');
const viewMode = ref<'list' | 'card'>('list');
const loading = ref(true);

// Gateway unified catalog state
const gatewayCatalog = ref<McpGatewayCatalogPayload | null>(null);
const syncingGateway = ref(false);
const selectedServiceType = ref<string>('all');
const selectedNetworkZone = ref<string>('all');
const selectedRiskLevel = ref<string>('all');
const activeGatewayTool = ref<McpGatewayToolItem | null>(null);

// Per-Profile MCP & Built-in Toolsets state (preserved)
const profiles = ref<ProfileItem[]>([]);
const selectedProfileName = ref<string>('incident-triage');
const mcpServers = ref<McpServerItem[]>([]);
const toolsetsMeta = ref<ToolsetMetadataItem[]>([]);

// Add MCP Modal (write-only secret)
const showAddMcp = ref(false);
const mcpForm = ref({
  name: '',
  category: '安全集成',
  transport: 'http' as 'http' | 'sse',
  target: '',
  secret: '',
  toolsCsv: 'query_events, get_asset_info',
});

// Copy MCP to other Profiles Modal
const copySourceMcp = ref<McpServerItem | null>(null);
const copyTargets = ref<string[]>([]);

const canSyncGateway = computed(
  () => props.userRole === 'platform_admin' || props.userRole === 'agent_admin'
);

const networkZoneOptions = computed(() => {
  const zones = gatewayCatalog.value?.network_zones || [];
  return zones.map((z) => ({
    value: z.network_zone,
    label: networkZoneLabel(z.network_zone),
    count: z.count,
  }));
});

const filteredGatewayTools = computed<McpGatewayToolItem[]>(() => {
  const all = gatewayCatalog.value?.tools || [];
  return all.filter((t) => {
    if (
      selectedServiceType.value !== 'all' &&
      t.service_type !== selectedServiceType.value
    ) {
      return false;
    }
    if (
      selectedNetworkZone.value !== 'all' &&
      t.network_zone !== selectedNetworkZone.value
    ) {
      return false;
    }
    if (
      selectedRiskLevel.value !== 'all' &&
      t.risk_level !== selectedRiskLevel.value
    ) {
      return false;
    }
    return true;
  });
});

interface GatewayServiceGroup {
  service_type: string;
  label: string;
  description: string;
  items: McpGatewayToolItem[];
}

const groupedGatewayTools = computed<GatewayServiceGroup[]>(() => {
  const svcMeta = new Map<string, McpGatewayServiceSummary>(
    (gatewayCatalog.value?.services || []).map((s) => [s.service_type, s])
  );
  const map = new Map<string, McpGatewayToolItem[]>();
  for (const t of filteredGatewayTools.value) {
    const list = map.get(t.service_type) || [];
    list.push(t);
    map.set(t.service_type, list);
  }
  return Array.from(map.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([stype, items]) => {
      const meta = svcMeta.get(stype);
      return {
        service_type: stype,
        label: meta?.label || items[0]?.service_label || stype.toUpperCase(),
        description: meta?.description || '',
        items,
      };
    });
});

const groupedToolsets = computed(() => {
  const map = new Map<string, ToolsetMetadataItem[]>();
  for (const t of toolsetsMeta.value) {
    const arr = map.get(t.category) || [];
    arr.push(t);
    map.set(t.category, arr);
  }
  return Array.from(map.entries()).map(([category, items]) => ({
    category,
    items,
  }));
});

const groupedMcps = computed(() => {
  const map = new Map<string, McpServerItem[]>();
  for (const m of mcpServers.value) {
    const arr = map.get(m.category) || [];
    arr.push(m);
    map.set(m.category, arr);
  }
  return Array.from(map.entries()).map(([category, items]) => ({
    category,
    items,
  }));
});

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

function riskLabel(risk: 'low' | 'medium' | 'high'): string {
  if (risk === 'high') return '高危写操作';
  if (risk === 'medium') return '中危';
  return '低危只读';
}

function riskClass(risk: 'low' | 'medium' | 'high'): string {
  if (risk === 'high') return 'text-rose-600 dark:text-rose-400 font-medium';
  if (risk === 'medium') return 'text-amber-600 dark:text-amber-400';
  return 'text-slate-500 dark:text-slate-400';
}

async function loadInitial() {
  loading.value = true;
  try {
    const [gwRes, pRes, tRes] = await Promise.all([
      platformApi.getMcpGatewayCatalog().catch(() => null),
      platformApi.listProfiles(),
      platformApi.listToolsetMetadata(),
    ]);
    gatewayCatalog.value = gwRes;
    profiles.value = pRes.items;
    toolsetsMeta.value = tRes.items;
    if (
      profiles.value.length > 0 &&
      !profiles.value.some((p) => p.name === selectedProfileName.value)
    ) {
      selectedProfileName.value = profiles.value[0].name;
    }
    await loadProfileMcp();
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '加载工具库失败', 'warn');
  } finally {
    loading.value = false;
  }
}

async function toggleAgentAccess(tool: McpGatewayToolItem) {
  const enable = !tool.agent_enabled;
  const action = enable ? '恢复已授权智能体的调用权限' : '立即阻止所有智能体的新调用';
  if (!window.confirm(`${tool.name} 将${action}。管理员测试和剧本不受影响。确认继续？`)) return;
  try {
    const result = await platformApi.setGatewayAgentAccess(tool.name, enable);
    gatewayCatalog.value = result;
    if (activeGatewayTool.value?.name === tool.name) {
      activeGatewayTool.value = result.tools.find(t => t.name === tool.name) || null;
    }
    emit('toast', enable ? '已恢复智能体调用' : '已停用智能体调用', 'success');
  } catch (error) {
    emit('toast', error instanceof Error ? error.message : '更新失败', 'warn');
  }
}

async function handleSyncGateway() {
  if (!canSyncGateway.value) {
    emit('toast', '仅管理员可执行 Gateway 目录同步', 'warn');
    return;
  }
  syncingGateway.value = true;
  try {
    const res = await platformApi.syncMcpGatewayCatalog();
    gatewayCatalog.value = res;
    if (activeGatewayTool.value) {
      activeGatewayTool.value =
        res.tools.find((t) => t.name === activeGatewayTool.value?.name) || null;
    }
    if (res.gateway.status === 'connected') {
      emit(
        'toast',
        `已从 Gateway 同步 ${res.summary.total_tools} 项工具（覆盖 ${res.summary.service_type_count} 类服务）`,
        'success'
      );
    } else {
      emit(
        'toast',
        res.gateway.error || 'Gateway 当前不可达，已保留缓存目录',
        'warn'
      );
    }
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '刷新同步失败', 'warn');
  } finally {
    syncingGateway.value = false;
  }
}

async function loadProfileMcp() {
  if (!selectedProfileName.value) return;
  try {
    const res = await platformApi.listProfileMcp(selectedProfileName.value);
    mcpServers.value = res.items;
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '加载 MCP 失败', 'warn');
  }
}

watch(selectedProfileName, () => {
  loadProfileMcp();
});

async function handleAddMcp() {
  if (!mcpForm.value.name.trim() || !mcpForm.value.target.trim()) {
    emit('toast', '请填写 MCP 名称与连接目标', 'warn');
    return;
  }
  try {
    const tools = mcpForm.value.toolsCsv
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const { server } = await platformApi.addProfileMcp(
      selectedProfileName.value,
      {
        name: mcpForm.value.name.trim(),
        category: mcpForm.value.category,
        transport: mcpForm.value.transport,
        target: mcpForm.value.target.trim(),
        secret: mcpForm.value.secret || undefined,
        tools,
      }
    );
    mcpServers.value = [server, ...mcpServers.value];
    showAddMcp.value = false;
    mcpForm.value.name = '';
    mcpForm.value.target = '';
    mcpForm.value.secret = '';
    emit(
      'toast',
      `已写入 Profile [${selectedProfileName.value}]（凭据只写不回显，已自动快照）`,
      'success'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '新增 MCP 失败', 'warn');
  }
}

async function handleDeleteMcp(mcp: McpServerItem) {
  try {
    await platformApi.deleteProfileMcp(selectedProfileName.value, mcp.id);
    mcpServers.value = mcpServers.value.filter((m) => m.id !== mcp.id);
    emit(
      'toast',
      `已从 [${selectedProfileName.value}] 移除 MCP「${mcp.name}」`,
      'warn'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '删除失败', 'warn');
  }
}

async function handleTestMcp(mcp: McpServerItem) {
  try {
    const res = await platformApi.testProfileMcp(
      selectedProfileName.value,
      mcp.id
    );
    emit(
      'toast',
      `${mcp.name} 连通性正常 (${res.latency_ms}ms)，发现 ${res.discovered_tools.length} 个工具：${res.discovered_tools.join(', ')}`,
      'success'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '连通性测试失败', 'warn');
  }
}

function openCopyModal(mcp: McpServerItem) {
  copySourceMcp.value = mcp;
  copyTargets.value = [];
}

async function confirmCopyMcp() {
  if (!copySourceMcp.value || copyTargets.value.length === 0) {
    emit('toast', '请至少选择一个目标 Profile', 'warn');
    return;
  }
  try {
    const res = await platformApi.copyProfileMcp(selectedProfileName.value, {
      mcp_id: copySourceMcp.value.id,
      target_profiles: copyTargets.value,
    });
    copySourceMcp.value = null;
    emit(
      'toast',
      `已复制 MCP 至 ${res.copied_to.join(', ')}（各 Profile 已自动打快照）`,
      'success'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '复制失败', 'warn');
  }
}

async function handleToggleDefault(item: ToolsetMetadataItem) {
  try {
    const res = await platformApi.updateToolsetMetadata({
      toolset_id: item.id,
      is_default: !item.is_default,
    });
    toolsetsMeta.value = toolsetsMeta.value.map((t) =>
      t.id === item.id ? res.item : t
    );
    emit(
      'toast',
      res.item.is_default
        ? `已将「${item.name}」标记为默认工具`
        : `已取消「${item.name}」默认工具标签`,
      'info'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '更新失败', 'warn');
  }
}

async function handleChangeRisk(
  item: ToolsetMetadataItem,
  risk: ToolsetMetadataItem['risk_level']
) {
  try {
    const res = await platformApi.updateToolsetMetadata({
      toolset_id: item.id,
      risk_level: risk,
    });
    toolsetsMeta.value = toolsetsMeta.value.map((t) =>
      t.id === item.id ? res.item : t
    );
    emit('toast', `已更新「${item.name}」风险分级为 ${risk}`, 'info');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '更新失败', 'warn');
  }
}

onMounted(() => {
  loadInitial();
});
</script>

<template>
  <div class="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden bg-[#f5f7fb] dark:bg-[#111318]">
    <!-- Header -->
    <div
      class="px-6 py-4 bg-white dark:bg-[#181b22] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3 shrink-0"
    >
      <div>
        <h1 class="text-[16px] font-semibold text-slate-900 dark:text-slate-100">
          工具库（Gateway 统一目录）
        </h1>
        <p class="text-[12.5px] text-slate-500 dark:text-slate-400 mt-0.5">
          接入内部 Gateway 统一暴露平台及各网段安全产品工具（<span class="font-mono">服务类型/工具名</span>），同时兼容 Profile 独立 MCP 与内置工具集。
        </p>
      </div>
      <div class="flex items-center gap-2">
        <button
          v-if="activeTab === 'gateway' && canSyncGateway"
          type="button"
          :disabled="syncingGateway"
          class="h-9 px-3.5 rounded-md bg-[#1476ff] hover:bg-[#0f64de] disabled:opacity-50 text-white text-[12.5px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          @click="handleSyncGateway"
        >
          <RefreshCw :class="['w-3.5 h-3.5', syncingGateway ? 'animate-spin' : '']" />
          {{ syncingGateway ? '同步中...' : '刷新同步网关目录' }}
        </button>
        <button
          v-else
          type="button"
          class="h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12.5px] inline-flex items-center gap-1 whitespace-nowrap shrink-0"
          @click="loadInitial"
        >
          <RefreshCw class="w-3.5 h-3.5" />
          刷新
        </button>
        <button
          v-if="activeTab === 'mcp'"
          type="button"
          class="h-9 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] text-white text-[13px] font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
          @click="showAddMcp = true"
        >
          <Plus class="w-4 h-4" />
          为当前 Profile 新增 MCP
        </button>
      </div>
    </div>

    <!-- Tab & Toolbar -->
    <div
      class="px-6 py-2.5 bg-white dark:bg-[#161920] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3 shrink-0"
    >
      <div class="flex items-center gap-5 text-[13px]">
        <button
          type="button"
          :class="[
            'py-1.5 border-b-2 font-medium whitespace-nowrap shrink-0 transition-colors',
            activeTab === 'gateway'
              ? 'border-[#1476ff] text-[#1476ff]'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
          ]"
          @click="activeTab = 'gateway'"
        >
          Gateway 工具目录
          <span
            v-if="gatewayCatalog"
            class="ml-1 font-mono text-[11.5px] tabular-nums opacity-75"
          >
            {{ gatewayCatalog.summary.total_tools }}
          </span>
        </button>
        <button
          type="button"
          :class="[
            'py-1.5 border-b-2 font-medium whitespace-nowrap shrink-0 transition-colors',
            activeTab === 'mcp'
              ? 'border-[#1476ff] text-[#1476ff]'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
          ]"
          @click="activeTab = 'mcp'"
        >
          Profile 独立 MCP
        </button>
        <button
          type="button"
          :class="[
            'py-1.5 border-b-2 font-medium whitespace-nowrap shrink-0 transition-colors',
            activeTab === 'builtin'
              ? 'border-[#1476ff] text-[#1476ff]'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
          ]"
          @click="activeTab = 'builtin'"
        >
          内置工具（风险分级 & 默认标签）
        </button>
      </div>

      <div class="flex items-center gap-3">
        <div v-if="activeTab === 'mcp'" class="flex items-center gap-2 text-[12.5px]">
          <span class="text-slate-500">当前目标 Profile：</span>
          <select
            v-model="selectedProfileName"
            class="h-8 px-2.5 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] text-[12.5px]"
          >
            <option v-for="p in profiles" :key="p.name" :value="p.name">
              {{ p.display_name }} ({{ p.name }})
            </option>
          </select>
        </div>

        <div class="flex rounded-md border border-slate-200 dark:border-[#323846] overflow-hidden">
          <button
            type="button"
            title="列表视图"
            :class="[
              'p-1.5',
              viewMode === 'list' ? 'bg-[#1476ff]/12 text-[#1476ff]' : 'text-slate-500',
            ]"
            @click="viewMode = 'list'"
          >
            <List class="w-4 h-4" />
          </button>
          <button
            type="button"
            title="卡片视图"
            :class="[
              'p-1.5',
              viewMode === 'card' ? 'bg-[#1476ff]/12 text-[#1476ff]' : 'text-slate-500',
            ]"
            @click="viewMode = 'card'"
          >
            <LayoutGrid class="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>

    <!-- Body -->
    <div class="flex-1 overflow-y-auto p-6">
      <div v-if="loading" class="py-12 text-center text-[13px] text-slate-400">
        正在加载工具库...
      </div>

      <!-- Tab 1: Gateway Unified Catalog -->
      <div v-else-if="activeTab === 'gateway'" class="max-w-[1380px] mx-auto space-y-4">
        <!-- Gateway Summary Bar -->
        <div
          v-if="gatewayCatalog"
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-[12px] text-slate-500 dark:text-slate-400 font-mono tabular-nums"
        >
          <div class="flex flex-wrap items-center gap-x-5 gap-y-1">
            <span>
              全量 <strong class="text-slate-900 dark:text-slate-100">{{ gatewayCatalog.summary.total_tools }}</strong>
            </span>
            <span>
              服务类型 <strong class="text-slate-900 dark:text-slate-100">{{ gatewayCatalog.summary.service_type_count }}</strong>
            </span>
            <span>
              本网 <strong class="text-slate-900 dark:text-slate-100">{{ gatewayCatalog.summary.intranet_tools }}</strong>
            </span>
            <span>
              跨网 <strong class="text-slate-900 dark:text-slate-100">{{ gatewayCatalog.summary.cross_network_tools }}</strong>
            </span>
          </div>

          <div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-400">
            <span v-if="gatewayCatalog.gateway.latency_ms !== null">
              {{ gatewayCatalog.gateway.latency_ms }}ms
            </span>
            <span v-if="gatewayCatalog.gateway.synced_at">
              同步于 {{ gatewayCatalog.gateway.synced_at }}
            </span>
          </div>
        </div>

        <!-- Degraded Error Notice -->
        <div
          v-if="gatewayCatalog?.gateway.error && gatewayCatalog.gateway.status !== 'connected'"
          class="rounded-lg border border-amber-200 dark:border-amber-800/50 bg-amber-50/70 dark:bg-amber-950/30 px-4 py-2.5 text-[12.5px] text-amber-800 dark:text-amber-200 flex items-center gap-2"
        >
          <AlertTriangle class="w-4 h-4 shrink-0" />
          <span>{{ gatewayCatalog.gateway.error }}</span>
        </div>

        <!-- Filter Bar (Service Type, Network Zone, Risk Level) -->
        <div class="flex flex-wrap items-center gap-2.5">
          <div class="flex items-center gap-2 text-[12px]">
            <span class="text-slate-500 dark:text-slate-400 whitespace-nowrap">服务类型</span>
            <select
              v-model="selectedServiceType"
              class="h-9 px-2.5 rounded-lg border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#181b22] text-[12px] text-slate-700 dark:text-slate-200"
            >
              <option value="all">全部服务类型</option>
              <option
                v-for="svc in gatewayCatalog?.services || []"
                :key="svc.service_type"
                :value="svc.service_type"
              >
                {{ svc.label }} ({{ svc.service_type }})
              </option>
            </select>
          </div>

          <div class="flex items-center gap-2 text-[12px]">
            <span class="text-slate-500 dark:text-slate-400 whitespace-nowrap">网络域</span>
            <select
              v-model="selectedNetworkZone"
              class="h-9 px-2.5 rounded-lg border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#181b22] text-[12px] text-slate-700 dark:text-slate-200"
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
          </div>

          <div class="flex items-center gap-2 text-[12px]">
            <span class="text-slate-500 dark:text-slate-400 whitespace-nowrap">风险分级</span>
            <select
              v-model="selectedRiskLevel"
              class="h-9 px-2.5 rounded-lg border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#181b22] text-[12px] text-slate-700 dark:text-slate-200"
            >
              <option value="all">全部风险分级</option>
              <option value="low">低危只读</option>
              <option value="medium">中危</option>
              <option value="high">高危写操作</option>
            </select>
          </div>

          <button
            v-if="
              selectedServiceType !== 'all' ||
              selectedNetworkZone !== 'all' ||
              selectedRiskLevel !== 'all'
            "
            type="button"
            class="h-9 px-3 rounded-lg border border-slate-200 dark:border-[#323846] text-[12px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 hover:bg-white dark:hover:bg-[#181b22]"
            @click="
              selectedServiceType = 'all';
              selectedNetworkZone = 'all';
              selectedRiskLevel = 'all';
            "
          >
            重置筛选
          </button>
        </div>

        <!-- Grouped Tools Area -->
        <div class="min-w-0 space-y-5">
          <div
            v-if="groupedGatewayTools.length === 0"
            class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-10 text-center space-y-2"
          >
            <div class="text-[13.5px] font-medium text-slate-700 dark:text-slate-200">
              当前筛选条件下暂无匹配的网关工具
            </div>
            <div class="text-[12px] text-slate-400">
              可重置服务类型、网络域或风险分级筛选条件，或点击右上角「刷新同步网关目录」重新拉取。
            </div>
            <button
              type="button"
              class="mt-2 h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12px] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#232836]"
              @click="
                selectedServiceType = 'all';
                selectedNetworkZone = 'all';
                selectedRiskLevel = 'all';
              "
            >
              重置全部筛选
            </button>
          </div>

            <section
              v-for="group in groupedGatewayTools"
              :key="group.service_type"
              class="space-y-2"
            >
              <div class="flex flex-wrap items-baseline justify-between gap-2 px-0.5">
                <div class="flex items-baseline gap-2">
                  <h2 class="text-[13.5px] font-semibold text-slate-900 dark:text-slate-100">
                    {{ group.label }}
                  </h2>
                  <span class="font-mono text-[12px] text-slate-400">
                    {{ group.service_type }}
                  </span>
                  <span
                    v-if="group.description"
                    class="hidden sm:inline text-[12px] text-slate-400"
                  >
                    · {{ group.description }}
                  </span>
                </div>
                <div class="text-[11.5px] font-mono tabular-nums text-slate-500 dark:text-slate-400">
                  {{ group.items.length }} 项
                </div>
              </div>

              <!-- List or Card View -->
              <div
                :class="
                  viewMode === 'card'
                    ? 'grid grid-cols-1 md:grid-cols-2 gap-3'
                    : 'rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#252a36]'
                "
              >
                <button
                  v-for="t in group.items"
                  :key="t.name"
                  type="button"
                  :class="[
                    'w-full text-left transition-colors group',
                    viewMode === 'card'
                      ? 'rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] hover:border-[#1476ff]/60 p-4 flex flex-col justify-between gap-2.5'
                      : 'px-4 py-3 hover:bg-slate-50/80 dark:hover:bg-[#1e222c] flex items-center justify-between gap-4',
                  ]"
                  @click="activeGatewayTool = t"
                >
                  <div class="min-w-0 flex-1 space-y-1">
                    <div class="flex items-center gap-2 min-w-0">
                      <Server class="w-3.5 h-3.5 text-[#1476ff] shrink-0" />
                      <span
                        class="font-mono text-[13px] font-semibold text-slate-900 dark:text-slate-100 group-hover:text-[#1476ff] truncate"
                      >
                        {{ toolDisplayName(t) }}
                        <span v-if="t.agent_enabled === false" class="text-amber-600 text-xs">智能体已停用</span>
                      </span>
                    </div>

                    <p class="text-[12px] text-slate-500 dark:text-slate-400 line-clamp-2">
                      {{ t.description }}
                    </p>

                    <div class="text-[11.5px] text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span class="text-slate-600 dark:text-slate-300">
                        所在网络：{{ networkZoneLabel(t.network_zone) }}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span :class="riskClass(t.risk_level)">
                        {{ riskLabel(t.risk_level) }}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span class="font-mono tabular-nums">
                        已授权 {{ t.authorized_profiles.length }} 个智能体
                      </span>
                    </div>
                  </div>

                  <div
                    :class="[
                      'flex items-center gap-1.5 text-[12px] text-slate-400 group-hover:text-[#1476ff] shrink-0',
                      viewMode === 'card' ? 'justify-end w-full pt-2 border-t border-slate-100 dark:border-[#252a36]' : '',
                    ]"
                  >
                    <span class="inline-flex items-center gap-0.5 whitespace-nowrap">
                      详情与调试
                      <ChevronRight class="w-3.5 h-3.5" />
                    </span>
                  </div>
                </button>
              </div>
            </section>
        </div>
      </div>

      <!-- Tab 2: Per-Profile MCP (Preserved) -->
      <div v-else-if="activeTab === 'mcp'" class="max-w-7xl mx-auto space-y-5">
        <div
          v-if="mcpServers.length === 0"
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-10 text-center text-[13px] text-slate-400"
        >
          Profile <code>{{ selectedProfileName }}</code> 暂未配置独立 MCP Server（点击右上角新增，或从其他 Profile 复制）。
        </div>

        <div v-for="group in groupedMcps" :key="group.category" class="space-y-2">
          <div class="text-[13px] font-semibold text-slate-700 dark:text-slate-200">
            {{ group.category }} ({{ group.items.length }})
          </div>

          <div
            :class="
              viewMode === 'card'
                ? 'grid grid-cols-1 md:grid-cols-2 gap-3.5'
                : 'rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#252a36]'
            "
          >
            <div
              v-for="m in group.items"
              :key="m.id"
              :class="[
                viewMode === 'card'
                  ? 'rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4 flex flex-col gap-3'
                  : 'px-4 py-3.5 flex flex-wrap items-center justify-between gap-3',
              ]"
            >
              <div class="min-w-0 flex-1 space-y-1">
                <div class="flex items-center gap-2 flex-wrap">
                  <span class="font-medium text-[13.5px]">{{ m.name }}</span>
                  <span class="text-[11.5px] font-mono text-slate-500">
                    {{ m.transport }}
                  </span>
                  <span
                    class="inline-flex items-center gap-0.5 text-[11.5px] text-emerald-600 dark:text-emerald-400"
                  >
                    <CheckCircle2 class="w-3 h-3" />已配置
                  </span>
                  <span
                    v-if="m.secret_configured"
                    class="text-[11px] font-mono text-slate-400"
                  >
                    凭据：{{ m.secret_masked }}（脱敏）
                  </span>
                </div>
                <div class="text-[12px] font-mono text-slate-500 truncate">{{ m.target }}</div>
                <div class="text-[11.5px] text-slate-400">
                  tools/list：{{ m.tools.join(', ') }}
                </div>
              </div>

              <div class="flex items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  class="h-8 px-2.5 rounded border border-slate-200 dark:border-[#323846] text-[12px] hover:bg-slate-50 dark:hover:bg-[#232836] inline-flex items-center gap-1"
                  @click="handleTestMcp(m)"
                >
                  <Wifi class="w-3.5 h-3.5 text-emerald-500" />
                  连通性测试
                </button>
                <button
                  type="button"
                  class="h-8 px-2.5 rounded border border-slate-200 dark:border-[#323846] text-[12px] hover:bg-slate-50 dark:hover:bg-[#232836] inline-flex items-center gap-1"
                  @click="openCopyModal(m)"
                >
                  <Copy class="w-3.5 h-3.5 text-[#1476ff]" />
                  复制到其他 Profile
                </button>
                <button
                  type="button"
                  class="h-8 px-2 rounded text-slate-400 hover:text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/30"
                  @click="handleDeleteMcp(m)"
                >
                  <Trash2 class="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Tab 3: Global Built-in Toolsets Metadata (Preserved) -->
      <div v-else class="max-w-7xl mx-auto space-y-5">
        <div
          class="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200/70 dark:border-amber-800/40 text-[12.5px] text-amber-800 dark:text-amber-200 flex items-center gap-2"
        >
          <ShieldAlert class="w-4 h-4 shrink-0" />
          <span>
            这里维护工具策略标签。Agno 内置检索使用 OpenViking，其他能力请通过 Gateway 或 HTTP/SSE MCP 单独授权。
          </span>
        </div>

        <div v-for="group in groupedToolsets" :key="group.category" class="space-y-2">
          <div class="text-[13px] font-semibold text-slate-700 dark:text-slate-200">
            {{ group.category }} ({{ group.items.length }})
          </div>

          <div
            :class="
              viewMode === 'card'
                ? 'grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5'
                : 'rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#252a36]'
            "
          >
            <div
              v-for="t in group.items"
              :key="t.id"
              :class="[
                viewMode === 'card'
                  ? 'rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4 flex flex-col gap-3'
                  : 'px-4 py-3 flex flex-wrap items-center justify-between gap-3',
              ]"
            >
              <div class="min-w-0 flex-1">
                <div class="flex items-center gap-2">
                  <span class="font-mono font-semibold text-[13px]">{{ t.name }}</span>
                  <span
                    v-if="t.is_default"
                    class="text-[11px] font-medium text-[#1476ff]"
                  >
                    · 默认工具
                  </span>
                </div>
                <p class="text-[12px] text-slate-500 mt-0.5">{{ t.desc }}</p>
              </div>

              <div class="flex items-center gap-2 shrink-0">
                <select
                  :value="t.risk_level"
                  class="h-8 px-2 rounded border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#14171d] text-[12px]"
                  @change="
                    handleChangeRisk(
                      t,
                      ($event.target as HTMLSelectElement)
                        .value as ToolsetMetadataItem['risk_level']
                    )
                  "
                >
                  <option value="low">低危（只读）</option>
                  <option value="medium">中危</option>
                  <option value="high">高危（强审计）</option>
                </select>

                <button
                  type="button"
                  :class="[
                    'h-8 px-2.5 rounded border text-[12px] font-medium transition-colors',
                    t.is_default
                      ? 'border-[#1476ff] bg-[#1476ff]/10 text-[#1476ff]'
                      : 'border-slate-200 dark:border-[#323846] text-slate-600 dark:text-slate-300',
                  ]"
                  @click="handleToggleDefault(t)"
                >
                  {{ t.is_default ? '已设默认' : '设为默认' }}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- MCP Gateway Tool Detail & Admin Test Drawer -->
    <GatewayToolDetailDrawer
      :tool="activeGatewayTool"
      :profiles="profiles"
      :user-role="userRole"
      @toggle-access="toggleAgentAccess"
      @close="activeGatewayTool = null"
      @toast="(msg, type) => emit('toast', msg, type)"
    />

    <!-- Add MCP Modal -->
    <div
      v-if="showAddMcp"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      @click.self="showAddMcp = false"
    >
      <div
        class="w-full max-w-lg rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4 shadow-2xl text-[13px]"
      >
        <div class="flex items-center justify-between">
          <h3 class="text-[15px] font-semibold">
            为 Profile [{{ selectedProfileName }}] 新增 MCP Server
          </h3>
          <button type="button" @click="showAddMcp = false">
            <X class="w-4 h-4" />
          </button>
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-[12px] font-medium mb-1">MCP 名称 *</label>
            <input
              v-model="mcpForm.name"
              type="text"
              placeholder="如 EDR 终端只读 MCP"
              class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
            />
          </div>
          <div>
            <label class="block text-[12px] font-medium mb-1">分类</label>
            <input
              v-model="mcpForm.category"
              type="text"
              class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
            />
          </div>
        </div>

        <div class="grid grid-cols-3 gap-3">
          <div>
            <label class="block text-[12px] font-medium mb-1">传输协议</label>
            <select
              v-model="mcpForm.transport"
              class="w-full h-9 px-2.5 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
            >
              <option value="http">HTTP / Streamable</option>
              <option value="sse">SSE</option>
            </select>
          </div>
          <div class="col-span-2">
            <label class="block text-[12px] font-medium mb-1">连接地址 / 命令 *</label>
            <input
              v-model="mcpForm.target"
              type="text"
              placeholder="http://10.20.12.25:9205/mcp"
              class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] font-mono text-[12px]"
            />
          </div>
        </div>

        <div>
          <label class="block text-[12px] font-medium mb-1">
            访问凭据 / API Token（写入 Profile .env，只写不回显明文）
          </label>
          <input
            v-model="mcpForm.secret"
            type="password"
            placeholder="留空表示无需认证凭据"
            class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
          />
        </div>

        <div>
          <label class="block text-[12px] font-medium mb-1">预期暴露工具（逗号分隔）</label>
          <input
            v-model="mcpForm.toolsCsv"
            type="text"
            class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] font-mono text-[12px]"
          />
        </div>

        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d]"
            @click="showAddMcp = false"
          >
            取消
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-[#1476ff] text-white font-medium"
            @click="handleAddMcp"
          >
            保存配置
          </button>
        </div>
      </div>
    </div>

    <!-- Copy MCP Modal -->
    <div
      v-if="copySourceMcp"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      @click.self="copySourceMcp = null"
    >
      <div
        class="w-full max-w-md rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4 shadow-2xl text-[13px]"
      >
        <h3 class="text-[15px] font-semibold">
          复制 MCP「{{ copySourceMcp.name }}」至其他 Profile
        </h3>
        <div class="space-y-2">
          <label
            v-for="p in profiles.filter((x) => x.name !== selectedProfileName)"
            :key="p.name"
            class="flex items-center gap-2.5 p-2.5 rounded-lg border border-slate-200 dark:border-[#2c3342] cursor-pointer"
          >
            <input
              v-model="copyTargets"
              type="checkbox"
              :value="p.name"
              class="rounded"
            />
            <span>{{ p.display_name }} ({{ p.name }})</span>
          </label>
        </div>
        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d]"
            @click="copySourceMcp = null"
          >
            取消
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-[#1476ff] text-white font-medium"
            @click="confirmCopyMcp"
          >
            确认复制
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
