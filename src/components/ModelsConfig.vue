<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import {
  Activity,
  AlertTriangle,
  Cpu,
  History,
  KeyRound,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../api/endpoints';
import type {
  ConfigSnapshotItem,
  MgmtAuditItem,
  PermissionLogItem,
  ProfileItem,
  ProviderItem,
  RuntimeProcessItem,
} from '../types';

const props = defineProps<{
  initialTab?: 'providers' | 'runtime' | 'snapshots' | 'audit';
}>();

const emit = defineEmits<{
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const activeTab = ref<'providers' | 'runtime' | 'snapshots' | 'audit'>(
  props.initialTab || 'providers'
);
const auditSubTab = ref<'permission' | 'mgmt'>('permission');
const loading = ref(true);

const providers = ref<ProviderItem[]>([]);
const profiles = ref<ProfileItem[]>([]);
const processes = ref<RuntimeProcessItem[]>([]);
const runtimeMeta = ref({
  rss: 0,
  max_processes: 6,
  idle_timeout_min: 15,
  hermes_version: 'Agno',
  openviking_mode: 'embedded',
  openviking_status: 'embedded',
});
const snapshots = ref<ConfigSnapshotItem[]>([]);
const permissionLogs = ref<PermissionLogItem[]>([]);
const mgmtAudits = ref<MgmtAuditItem[]>([]);

// Write-only provider secret apply modal
const applyingProvider = ref<ProviderItem | null>(null);
const secretForm = ref({
  base_url: '',
  api_key: '',
  target_profiles: [] as string[],
});

// Rollback confirmation modal
const rollbackTarget = ref<ConfigSnapshotItem | null>(null);

watch(
  () => props.initialTab,
  (val) => {
    if (val) activeTab.value = val;
  }
);

async function loadAll() {
  loading.value = true;
  try {
    const [provRes, profRes, procRes, snapRes, permRes, mgmtRes] =
      await Promise.all([
        platformApi.listProviders(),
        platformApi.listProfiles(),
        platformApi.listRuntimeProcesses(),
        platformApi.listSnapshots(),
        platformApi.listPermissionLogs(),
        platformApi.listMgmtAudits(),
      ]);
    providers.value = provRes.items;
    profiles.value = profRes.items;
    processes.value = procRes.items;
    runtimeMeta.value = {
      rss: Number((procRes as { shared_rss_mb?: number }).shared_rss_mb || 0),
      max_processes: procRes.max_processes,
      idle_timeout_min: procRes.idle_timeout_min,
      hermes_version: procRes.hermes_version,
      openviking_mode: procRes.openviking?.mode || 'embedded',
      openviking_status: procRes.openviking?.status || 'embedded',
    };
    snapshots.value = snapRes.items;
    permissionLogs.value = permRes.items;
    mgmtAudits.value = mgmtRes.items;
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '加载运维数据失败', 'warn');
  } finally {
    loading.value = false;
  }
}

function openApplySecretModal(p: ProviderItem) {
  applyingProvider.value = p;
  secretForm.value = {
    base_url: p.base_url,
    api_key: '',
    target_profiles: [...p.applied_profiles],
  };
}

async function handleApplySecret() {
  if (!applyingProvider.value) return;
  try {
    const res = await platformApi.applyProviderSecret({
      provider_id: applyingProvider.value.id,
      base_url: secretForm.value.base_url,
      api_key: secretForm.value.api_key,
      target_profiles: secretForm.value.target_profiles,
    });
    providers.value = providers.value.map((p) =>
      p.id === res.provider.id ? res.provider : p
    );
    applyingProvider.value = null;
    emit(
      'toast',
      `凭据已下发至 ${res.applied_profiles.length} 个 Profile 的 .env（不落平台明文，快照 ${res.snapshot_id}）`,
      'success'
    );
    loadAll();
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '写入失败', 'warn');
  }
}

async function handleRestartProcess(profileName: string) {
  try {
    await platformApi.restartProfile(profileName);
    emit('toast', `已重新加载 Profile [${profileName}] 的配置`, 'success');
    loadAll();
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '重启失败', 'warn');
  }
}

async function confirmRollback() {
  if (!rollbackTarget.value) return;
  const target = rollbackTarget.value;
  rollbackTarget.value = null;
  try {
    const res = await platformApi.rollbackSnapshot(target.id);
    emit(
      'toast',
      `已回滚至快照 ${res.snapshot_id}，并回收重启 ${res.restarted_profiles.length} 个活跃进程`,
      'success'
    );
    loadAll();
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '回滚失败', 'warn');
  }
}

onMounted(() => {
  loadAll();
});
</script>

<template>
  <div class="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden bg-[#f5f7fb] dark:bg-[#111318]">
    <!-- Header -->
    <div
      class="px-6 py-4 bg-white dark:bg-[#181b22] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3 shrink-0"
    >
      <div>
        <h1 class="text-[16px] font-semibold">
          模型凭据与 Runtime 运维中心（{{ runtimeMeta.hermes_version }}）
        </h1>
        <p class="text-[12.5px] text-slate-500 dark:text-slate-400 mt-0.5">
          模型凭据只写不回显（落各 Profile 600 权限 .env）；统一观测 Runtime 容器 共享运行时、Git 快照与工具调用审计。
        </p>
      </div>
      <button
        type="button"
        class="h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12.5px] inline-flex items-center gap-1.5"
        @click="loadAll"
      >
        <RefreshCw class="w-3.5 h-3.5" />
        刷新全部状态
      </button>
    </div>

    <!-- Tabs -->
    <div
      class="px-6 pt-2 bg-white dark:bg-[#161920] border-b border-slate-200 dark:border-[#2a2f3c] flex gap-5 text-[13px] shrink-0"
    >
      <button
        v-for="tab in [
          { id: 'providers', label: '模型与凭据下发', icon: KeyRound },
          { id: 'runtime', label: 'Agno 运行监控', icon: Cpu },
          { id: 'snapshots', label: 'Git 配置快照与回滚', icon: History },
          { id: 'audit', label: '工具与变更审计', icon: ShieldCheck },
        ] as const"
        :key="tab.id"
        type="button"
        :class="[
          'pb-2.5 border-b-2 font-medium inline-flex items-center gap-1.5',
          activeTab === tab.id
            ? 'border-[#1476ff] text-[#1476ff]'
            : 'border-transparent text-slate-500',
        ]"
        @click="activeTab = tab.id"
      >
        <component :is="tab.icon" class="w-4 h-4" />
        {{ tab.label }}
      </button>
    </div>

    <!-- Content -->
    <div class="flex-1 overflow-y-auto p-6">
      <div v-if="loading" class="py-12 text-center text-[13px] text-slate-400">
        正在加载模型与运行态监控数据...
      </div>

      <!-- Tab 1: Providers & Models -->
      <div v-else-if="activeTab === 'providers'" class="max-w-6xl mx-auto space-y-4">
        <div
          v-for="prov in providers"
          :key="prov.id"
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
        >
          <div
            class="px-5 py-4 border-b border-slate-100 dark:border-[#252a36] flex flex-wrap items-center justify-between gap-3"
          >
            <div>
              <div class="flex items-center gap-2">
                <h2 class="font-semibold text-[14.5px]">{{ prov.name }}</h2>
                <span class="px-2 py-0.5 rounded bg-slate-100 dark:bg-[#232836] text-[11px]">
                  {{ prov.protocol }}
                </span>
                <span class="text-[11.5px] text-emerald-600 dark:text-emerald-400">
                  TTFT {{ prov.latency_ms }}ms
                </span>
              </div>
              <div class="text-[12px] font-mono text-slate-400 mt-0.5">
                {{ prov.base_url }} · 凭据：{{ prov.api_key_masked }}（只写不回显）
              </div>
            </div>

            <button
              type="button"
              class="h-8 px-3.5 rounded-md bg-[#1476ff] text-white text-[12.5px] font-medium inline-flex items-center gap-1.5"
              @click="openApplySecretModal(prov)"
            >
              <KeyRound class="w-3.5 h-3.5" />
              更新凭据并下发 Profile
            </button>
          </div>

          <div class="px-5 py-3 divide-y divide-slate-100 dark:divide-[#252a36] text-[13px]">
            <div
              v-for="m in prov.models"
              :key="m.id"
              class="py-2.5 flex items-center justify-between gap-3"
            >
              <div>
                <span class="font-medium">{{ m.display_name }}</span>
                <span class="ml-2 font-mono text-[11.5px] text-slate-400">{{ m.id }}</span>
              </div>
              <div class="flex items-center gap-3 text-[12px] text-slate-500">
                <span>{{ m.capability }}</span>
                <span class="font-mono">{{ m.context_window }}</span>
              </div>
            </div>
          </div>

          <div
            class="px-5 py-2.5 bg-slate-50 dark:bg-[#14171d] text-[12px] text-slate-500"
          >
            已下发同步至 Profiles：{{ prov.applied_profiles.join(', ') || '无' }}
          </div>
        </div>
      </div>

      <!-- Tab 2: ACP Process Pool -->
      <div v-else-if="activeTab === 'runtime'" class="max-w-6xl mx-auto space-y-4">
        <div class="grid grid-cols-1 sm:grid-cols-4 gap-3.5">
          <div class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4">
            <div class="text-[12px] text-slate-500">会话与任务 / 并发上限</div>
            <div class="text-[22px] font-semibold mt-1 font-mono">
              {{ processes.reduce((n,p) => n + p.active_tasks + p.active_sessions, 0) }} /
              {{ runtimeMeta.max_processes }}
            </div>
          </div>
          <div class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4">
            <div class="text-[12px] text-slate-500">已配置角色</div>
            <div class="text-[22px] font-semibold mt-1 font-mono">
              {{ processes.length }}
            </div>
          </div>
          <div class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4">
            <div class="text-[12px] text-slate-500">共享进程 RSS</div>
            <div class="text-[22px] font-semibold mt-1 font-mono">
              {{ runtimeMeta.rss.toFixed(1) }} MiB
            </div>
          </div>
          <div class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4">
            <div class="text-[12px] text-slate-500">OpenViking 知识服务</div>
            <div class="text-[18px] font-semibold mt-1.5 font-mono">
              {{ runtimeMeta.openviking_mode }} ({{ runtimeMeta.openviking_status }})
            </div>
          </div>
        </div>

        <div
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
        >
          <table class="w-full text-left text-[12.5px]">
            <thead
              class="bg-slate-50 dark:bg-[#14171d] border-b border-slate-200 dark:border-[#2a2f3c] text-slate-500"
            >
              <tr>
                <th class="px-4 py-2.5 font-medium">Profile</th>
                <th class="px-4 py-2.5 font-medium">档位</th>
                <th class="px-4 py-2.5 font-medium">角色状态</th>
                <th class="px-4 py-2.5 font-medium">活跃会话 / 任务</th>
                <th class="px-4 py-2.5 font-medium">执行方式</th>
                <th class="px-4 py-2.5 font-medium">最近活跃</th>
                <th class="px-4 py-2.5 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 dark:divide-[#252a36]">
              <tr v-for="proc in processes" :key="proc.profile">
                <td class="px-4 py-3">
                  <div class="font-medium">{{ proc.display_name }}</div>
                  <div class="font-mono text-[11px] text-slate-400">{{ proc.profile }}</div>
                </td>
                <td class="px-4 py-3">
                  {{ proc.tier === 'resident' ? '常驻' : '按需' }}
                </td>
                <td class="px-4 py-3 font-mono">
                  <span
                    :class="[
                      'inline-flex items-center gap-1.5',
                      proc.status === 'running'
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : proc.status === 'pending_recycle'
                          ? 'text-amber-600'
                          : 'text-slate-400',
                    ]"
                  >
                    <Activity class="w-3.5 h-3.5" />
                    {{ proc.status }} {{ proc.pid ? `(${proc.pid})` : '' }}
                  </span>
                </td>
                <td class="px-4 py-3 font-mono">
                  {{ proc.active_sessions }} 会话 / {{ proc.active_tasks }} 任务 (上限 {{ proc.task_concurrency_limit }})
                </td>
                <td class="px-4 py-3 font-mono">进程内</td>
                <td class="px-4 py-3 text-slate-500">{{ proc.last_active_at }}</td>
                <td class="px-4 py-3 text-right">
                  <button
                    type="button"
                    class="h-7 px-2.5 rounded border border-slate-200 dark:border-[#323846] text-[12px] hover:bg-slate-50 dark:hover:bg-[#232836] inline-flex items-center gap-1"
                    @click="handleRestartProcess(proc.profile)"
                  >
                    <RotateCcw class="w-3 h-3" />
                    重载配置
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Tab 3: Git Snapshots & Rollback -->
      <div v-else-if="activeTab === 'snapshots'" class="max-w-6xl mx-auto space-y-3">
        <div
          class="p-3 rounded-lg bg-slate-100 dark:bg-[#191d27] text-[12.5px] text-slate-600 dark:text-slate-300"
        >
          每次配置写操作或共享技能镜像同步前，桥接层均对 <code>profiles</code> 目录做一次独立 Git 快照（保留 ≥ 30 天）；回滚将检出指定快照并刷新相关角色配置。
        </div>

        <div
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#252a36]"
        >
          <div
            v-for="snap in snapshots"
            :key="snap.id"
            class="px-5 py-3.5 flex flex-wrap items-center justify-between gap-3"
          >
            <div class="space-y-0.5 min-w-0 flex-1">
              <div class="flex items-center gap-2">
                <span class="font-mono font-semibold text-[13px] text-[#1476ff]">
                  {{ snap.id }}
                </span>
                <span class="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-[#232836] font-mono text-[11px]">
                  git:{{ snap.commit_hash }}
                </span>
                <span class="text-[12px] text-slate-400">{{ snap.created_at }}</span>
              </div>
              <div class="text-[13px]">{{ snap.summary }}</div>
              <div class="text-[11.5px] text-slate-400">
                操作人：{{ snap.operator }} · 触发：{{ snap.trigger_action }}
              </div>
            </div>

            <button
              type="button"
              class="h-8 px-3 rounded-md border border-amber-300 dark:border-amber-800 text-amber-700 dark:text-amber-300 text-[12px] font-medium hover:bg-amber-50 dark:hover:bg-amber-950/30 inline-flex items-center gap-1"
              @click="rollbackTarget = snap"
            >
              <RotateCcw class="w-3.5 h-3.5" />
              回滚到此快照
            </button>
          </div>
        </div>
      </div>

      <!-- Tab 4: Audits (permission_log & mgmt_audit) -->
      <div v-else class="max-w-6xl mx-auto space-y-4">
        <div class="flex gap-2">
          <button
            type="button"
            :class="[
              'h-8 px-3.5 rounded-md text-[12.5px] font-medium',
              auditSubTab === 'permission'
                ? 'bg-[#1476ff] text-white'
                : 'bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c]',
            ]"
            @click="auditSubTab = 'permission'"
          >
            工具调用审计（permission_log · {{ permissionLogs.length }}）
          </button>
          <button
            type="button"
            :class="[
              'h-8 px-3.5 rounded-md text-[12.5px] font-medium',
              auditSubTab === 'mgmt'
                ? 'bg-[#1476ff] text-white'
                : 'bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c]',
            ]"
            @click="auditSubTab = 'mgmt'"
          >
            配置变更审计（mgmt_audit · {{ mgmtAudits.length }}）
          </button>
        </div>

        <div
          v-if="auditSubTab === 'permission'"
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
        >
          <table class="w-full text-left text-[12.5px]">
            <thead class="bg-slate-50 dark:bg-[#14171d] border-b border-slate-200 dark:border-[#2a2f3c] text-slate-500">
              <tr>
                <th class="px-4 py-2.5">时间</th>
                <th class="px-4 py-2.5">Profile / 调用人</th>
                <th class="px-4 py-2.5">来源对象</th>
                <th class="px-4 py-2.5">工具与参数摘要</th>
                <th class="px-4 py-2.5">决策 / 风险</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 dark:divide-[#252a36]">
              <tr v-for="log in permissionLogs" :key="log.id">
                <td class="px-4 py-2.5 font-mono text-[11.5px] text-slate-500">{{ log.timestamp }}</td>
                <td class="px-4 py-2.5">
                  <span class="font-mono font-medium">{{ log.profile }}</span>
                  <div class="text-[11px] text-slate-400">{{ log.user_id }}</div>
                </td>
                <td class="px-4 py-2.5 font-mono text-[11.5px]">
                  {{ log.target_type }}:{{ log.target_id }}
                </td>
                <td class="px-4 py-2.5">
                  <span class="font-mono font-medium">{{ log.tool_name }}</span>
                  <div class="text-[11.5px] text-slate-500 truncate max-w-md">{{ log.args_summary }}</div>
                </td>
                <td class="px-4 py-2.5">
                  <span class="px-1.5 py-0.5 rounded text-[11px] bg-amber-50 text-amber-700 dark:bg-amber-950/40 dark:text-amber-300">
                    工具调用 · {{ log.risk_level }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div
          v-else
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
        >
          <table class="w-full text-left text-[12.5px]">
            <thead class="bg-slate-50 dark:bg-[#14171d] border-b border-slate-200 dark:border-[#2a2f3c] text-slate-500">
              <tr>
                <th class="px-4 py-2.5">时间</th>
                <th class="px-4 py-2.5">操作人 / Profile</th>
                <th class="px-4 py-2.5">接口</th>
                <th class="px-4 py-2.5">变更摘要</th>
                <th class="px-4 py-2.5">快照 ID</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 dark:divide-[#252a36]">
              <tr v-for="a in mgmtAudits" :key="a.id">
                <td class="px-4 py-2.5 font-mono text-[11.5px] text-slate-500">{{ a.timestamp }}</td>
                <td class="px-4 py-2.5">
                  <div>{{ a.operator }}</div>
                  <div class="font-mono text-[11px] text-slate-400">{{ a.profile }}</div>
                </td>
                <td class="px-4 py-2.5 font-mono text-[11.5px]">{{ a.endpoint }}</td>
                <td class="px-4 py-2.5">
                  <span
                    v-if="a.high_risk"
                    class="mr-1.5 px-1.5 py-0.5 rounded bg-rose-100 text-rose-700 text-[10.5px] font-medium"
                  >
                    高危审计
                  </span>
                  {{ a.summary }}
                </td>
                <td class="px-4 py-2.5 font-mono text-[11.5px] text-[#1476ff]">{{ a.snapshot_id }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Apply Provider Secret Modal -->
    <div
      v-if="applyingProvider"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      @click.self="applyingProvider = null"
    >
      <div
        class="w-full max-w-md rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4 shadow-2xl text-[13px]"
      >
        <div class="flex items-center justify-between">
          <h3 class="text-[15px] font-semibold">
            更新凭据 · {{ applyingProvider.name }}
          </h3>
          <button type="button" @click="applyingProvider = null">
            <X class="w-4 h-4" />
          </button>
        </div>

        <div>
          <label class="block text-[12px] font-medium mb-1">Base URL</label>
          <input
            v-model="secretForm.base_url"
            type="text"
            class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] font-mono text-[12px]"
          />
        </div>

        <div>
          <label class="block text-[12px] font-medium mb-1">
            新 API Key（写入目标 Profile .env，只写不回显明文）
          </label>
          <input
            v-model="secretForm.api_key"
            type="password"
            placeholder="留空则保持既有密钥不变"
            class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
          />
        </div>

        <div>
          <label class="block text-[12px] font-medium mb-1.5">勾选下发目标 Profiles：</label>
          <div class="space-y-1.5">
            <label
              v-for="p in profiles"
              :key="p.name"
              class="flex items-center gap-2 text-[12.5px] cursor-pointer"
            >
              <input
                v-model="secretForm.target_profiles"
                type="checkbox"
                :value="p.name"
                class="rounded"
              />
              <span>{{ p.display_name }} ({{ p.name }})</span>
            </label>
          </div>
        </div>

        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d]"
            @click="applyingProvider = null"
          >
            取消
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-[#1476ff] text-white font-medium"
            @click="handleApplySecret"
          >
            下发写入并快照
          </button>
        </div>
      </div>
    </div>

    <!-- Snapshot Rollback Confirmation Modal -->
    <div
      v-if="rollbackTarget"
      class="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4"
      @click.self="rollbackTarget = null"
    >
      <div
        class="w-full max-w-md rounded-xl bg-white dark:bg-[#1d212c] border border-slate-200 dark:border-[#343b4d] p-5 space-y-4 shadow-2xl"
      >
        <div class="flex items-start gap-3">
          <AlertTriangle class="w-5 h-5 text-amber-500 shrink-0 mt-0.5" />
          <div>
            <h3 class="text-[15px] font-semibold">确认回滚配置快照？</h3>
            <p class="text-[13px] text-slate-600 dark:text-slate-300 mt-1.5 leading-5">
              将把 <code>profiles</code> 目录检出至快照
              <strong>{{ rollbackTarget.id }}</strong>（<code>git:{{ rollbackTarget.commit_hash }}</code>），并自动重新加载受影响的角色。
            </p>
          </div>
        </div>
        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#3b4254] text-[13px]"
            @click="rollbackTarget = null"
          >
            取消
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-amber-600 hover:bg-amber-700 text-white text-[13px] font-medium"
            @click="confirmRollback"
          >
            确认回滚
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
