<script setup lang="ts">
import { computed, h, nextTick, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  TrBubble,
  TrHistory,
  TrPrompts,
  TrSender,
  type HistoryGroup,
  type HistoryItem,
  type PromptProps,
} from '@opentiny/tiny-robot';
import {
  AlertTriangle,
  Archive,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  FileJson,
  FilePlus2,
  FileText,
  Link2,
  Loader2,
  MessageSquare,
  Network,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Square,
  User,
  Workflow,
  Wrench,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../api/endpoints';
import { useChatSessionStore } from '../stores/chatSessionStore';
import type {
  ConversationItem,
  FollowupNoteType,
  IncidentItem,
  PendingIncidentLaunch,
  PendingPlaybookLaunch,
  PendingSwarmLaunch,
  PlaybookAiAssistResponse,
  SwarmTemplateItem,
} from '../types';
import MessageContent from './MessageContent.vue';

const props = defineProps<{
  initialProfile?: string | null;
}>();

const emit = defineEmits<{
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
  (e: 'open-audit'): void;
  (e: 'consumed-initial-profile'): void;
  (e: 'promote-incident', launch: PendingIncidentLaunch): void;
  (e: 'promote-swarm', launch: PendingSwarmLaunch): void;
  (e: 'promote-playbook', launch: PendingPlaybookLaunch): void;
}>();

const store = useChatSessionStore();

const agents = store.agents;
const conversations = store.conversations;
const activeConvId = store.activeConvId;
const selectedNewAgent = store.selectedNewAgent;
const messages = store.messages;
const loadingList = store.loadingList;
const loadingMessages = store.loadingMessages;
const wsState = store.wsState;
const runtimeNotice = store.runtimeNotice;
const wsErrorBanner = store.wsErrorBanner;
const isStreaming = store.isStreaming;
const syncingHistory = store.syncingHistory;
const expandedTools = store.expandedTools;
const fullToolOutputs = store.fullToolOutputs;
const loadingToolOutput = store.loadingToolOutput;
const activeConversation = store.activeConversation;
const activeAgent = store.activeAgent;

const sessionSearch = ref('');
const inputValue = ref('');
const bubbleListRef = ref<HTMLDivElement | null>(null);
const swarmTemplates = ref<SwarmTemplateItem[]>([]);
const showTopTemplateMenu = ref(false);
const slashDismissed = ref(false);
const playbookDraft = ref<PlaybookAiAssistResponse | null>(null);
const generatingPlaybookDraft = ref(false);
const promotingIncident = ref(false);

// One-click write-back from assistant replies into Incident follow-up notes
const writebackMsgId = ref<string | null>(null);
const writebackIncidentId = ref('');
const writebackNoteType = ref<FollowupNoteType>('triage_result');
const writebackBusy = ref(false);
const writebackCandidates = ref<IncidentItem[]>([]);
const writebackLoadingList = ref(false);
const writtenNoteMap = ref<Record<string, { incidentId: string; noteType: FollowupNoteType }>>({});

const linkedIncidentId = computed(() => {
  const conv = activeConversation.value;
  if (conv?.source_type === 'incident' && conv.source_id) {
    return conv.source_id;
  }
  return '';
});

const isSlashCommandMode = computed(() => {
  const trimmed = inputValue.value.trimStart();
  return trimmed.startsWith('/') && !slashDismissed.value;
});

const parsedSlashInput = computed(() => {
  const trimmed = inputValue.value.trimStart();
  if (!trimmed.startsWith('/')) {
    return { keyword: '', customGoal: '' };
  }
  const withoutSlash = trimmed.slice(1);
  const firstSpace = withoutSlash.search(/\s/);
  if (firstSpace === -1) {
    return { keyword: withoutSlash.toLowerCase(), customGoal: '' };
  }
  return {
    keyword: withoutSlash.slice(0, firstSpace).toLowerCase(),
    customGoal: withoutSlash.slice(firstSpace + 1).trim(),
  };
});

const slashFilteredTemplates = computed(() => {
  const kw = parsedSlashInput.value.keyword;
  if (!kw) return swarmTemplates.value;
  return swarmTemplates.value.filter(
    (t) =>
      t.name.toLowerCase().includes(kw) ||
      t.id.toLowerCase().includes(kw) ||
      (t.category || '').toLowerCase().includes(kw) ||
      (t.description || '').toLowerCase().includes(kw)
  );
});

watch(inputValue, (val) => {
  if (!val.trimStart().startsWith('/')) {
    slashDismissed.value = false;
  }
});

interface SecOpsHistoryItem extends HistoryItem {
  id: string;
  title: string;
  sourceType: ConversationItem['source_type'];
  agentLabel: string;
}

const groupedHistoryData = computed<HistoryGroup<SecOpsHistoryItem>[]>(() => {
  const q = sessionSearch.value.trim().toLowerCase();
  const filtered = conversations.value.filter(
    (c) =>
      !c.archived &&
      (c.title.toLowerCase().includes(q) ||
        (c.source_id || '').toLowerCase().includes(q))
  );
  const groups = new Map<string, SecOpsHistoryItem[]>();
  for (const c of filtered) {
    const ag = agents.value.find((a) => a.name === c.profile);
    const groupLabel =
      c.source_type === 'incident'
        ? '事件深链研判'
        : c.source_type === 'alert'
          ? '告警深链研判'
          : c.source_type === 'ticket'
            ? '工单深链协助'
            : '日常运营对话';
    const list = groups.get(groupLabel) || [];
    list.push({
      id: c.id,
      title: c.title,
      sourceType: c.source_type,
      agentLabel: ag?.display_name || c.profile,
    });
    groups.set(groupLabel, list);
  }
  return Array.from(groups.entries()).map(([group, items]) => ({
    group,
    items,
  }));
});

const starterPrompts: PromptProps[] = [
  {
    id: 'p1',
    label: '核查高危外联告警',
    description: '结合 SIEM 与威胁情报库研判主机异常 PowerShell 外联',
  },
  {
    id: 'p2',
    label: 'WAF 误报规则排查',
    description: '核查业务结算接口触发 CRS 942100 的最小粒度加白建议',
  },
  {
    id: 'p3',
    label: '查询新业务安全合规基线',
    description: '检索 OpenViking 业务文档获取对外 API 上线评审要求',
  },
];

const userAvatarNode = h(
  'div',
  {
    class:
      'w-7 h-7 rounded-full bg-slate-200 dark:bg-[#2a3142] text-slate-700 dark:text-slate-200 flex items-center justify-center',
  },
  [h(User, { class: 'w-4 h-4' })]
);

const botAvatarNode = h(
  'div',
  {
    class:
      'w-7 h-7 rounded-full bg-[#1476ff] text-white flex items-center justify-center',
  },
  [h(Bot, { class: 'w-4 h-4' })]
);

function scrollToBottom() {
  nextTick(() => {
    if (bubbleListRef.value) {
      bubbleListRef.value.scrollTop = bubbleListRef.value.scrollHeight;
    }
  });
}

watch(
  () => store.messageVersion.value,
  () => {
    scrollToBottom();
  }
);

watch(
  () => props.initialProfile,
  (profileName) => {
    if (
      profileName &&
      !loadingList.value &&
      agents.value.some((a) => a.name === profileName)
    ) {
      selectedNewAgent.value = profileName;
      emit('consumed-initial-profile');
      store.createConversation(profileName);
    }
  }
);

async function handleCreateConversation(
  profileName?: string,
  sourceType: 'manual' | 'alert' | 'ticket' = 'manual',
  sourceId?: string
) {
  await store.createConversation(profileName, sourceType, sourceId);
}

async function handleArchiveActive() {
  await store.archiveActiveConversation();
}

async function loadSwarmTemplates() {
  try {
    const res = await platformApi.listSwarmTemplates();
    swarmTemplates.value = res.items;
  } catch {
    swarmTemplates.value = [];
  }
}

function buildConversationBackground(): string {
  return messages.value
    .filter((m) => m.event_type === 'text' && m.content)
    .slice(-4)
    .map((m) => `[${m.role}] ${(m.content || '').slice(0, 300)}`)
    .join('\n');
}

function promoteConversationWithTemplate(
  tpl?: SwarmTemplateItem | null,
  customGoal?: string
) {
  showTopTemplateMenu.value = false;
  const conv = activeConversation.value;
  const baseTitle = conv?.title || '当前安全会话';
  const launchTitle = tpl
    ? `${tpl.name} · ${baseTitle}`
    : `协作研判 · ${baseTitle}`;

  if (inputValue.value.trimStart().startsWith('/')) {
    inputValue.value = '';
  }

  emit('promote-swarm', {
    action: 'create',
    templateId: tpl?.id,
    sourceType: conv?.source_type || 'manual',
    sourceId: conv?.source_id || undefined,
    title: launchTitle.slice(0, 100),
    goal: (customGoal || '').trim() || undefined,
    background: buildConversationBackground(),
  });
}

async function promoteConversationToIncident() {
  const conv = activeConversation.value;
  if (!conv || promotingIncident.value) return;
  promotingIncident.value = true;
  try {
    const res = await platformApi.createIncident({
      title: `会话升级 · ${conv.title}`.slice(0, 120),
      summary: buildConversationBackground() || `由安全会话「${conv.title}」(${conv.id}) 升级创建的安全事件`,
      severity: 'high',
      category: 'intrusion',
      source_type: 'conversation',
      source_id: conv.id,
    });
    emit('toast', `已升级为安全事件 ${res.incident.id}`, 'success');
    emit('promote-incident', { action: 'open', incidentId: res.incident.id });
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '升级为安全事件失败', 'warn');
  } finally {
    promotingIncident.value = false;
  }
}

async function toggleMessageWriteback(msgId: string) {
  if (writebackMsgId.value === msgId) {
    writebackMsgId.value = null;
    return;
  }
  writebackMsgId.value = msgId;
  writebackNoteType.value = 'triage_result';
  if (linkedIncidentId.value) {
    writebackIncidentId.value = linkedIncidentId.value;
    return;
  }
  writebackLoadingList.value = true;
  try {
    const res = await platformApi.listIncidents({ status: 'active', limit: 30 });
    writebackCandidates.value = res.items || [];
    if (!writebackIncidentId.value && writebackCandidates.value.length > 0) {
      writebackIncidentId.value = writebackCandidates.value[0].id;
    }
  } catch {
    writebackCandidates.value = [];
  } finally {
    writebackLoadingList.value = false;
  }
}

async function submitMessageWriteback(msgId: string, content: string) {
  const targetIncId = (linkedIncidentId.value || writebackIncidentId.value || '').trim();
  if (!targetIncId) {
    emit('toast', '请先选择目标安全事件', 'warn');
    return;
  }
  const cleanText = (content || '').trim();
  if (!cleanText) return;
  writebackBusy.value = true;
  try {
    const agentSlug = activeAgent.value?.name || 'incident-triage';
    const noteLabel =
      writebackNoteType.value === 'triage_result'
        ? '对话研判摘录'
        : writebackNoteType.value === 'remediation_result'
          ? '对话处置结果'
          : '对话跟进说明';
    const res = await platformApi.addIncidentNote(targetIncId, {
      content: cleanText.slice(0, 10000),
      note_type: writebackNoteType.value,
      title: `${noteLabel} · ${activeConversation.value?.title || agentSlug}`.slice(0, 120),
      actor_type: 'agent',
      actor_id: agentSlug,
      source_type: 'conversation',
      source_id: activeConversation.value?.id || undefined,
    });
    writtenNoteMap.value = {
      ...writtenNoteMap.value,
      [msgId]: { incidentId: targetIncId, noteType: writebackNoteType.value },
    };
    writebackMsgId.value = null;
    const iocHint =
      res.extracted_iocs_added > 0 ? `，并自动提取 ${res.extracted_iocs_added} 项 IOC` : '';
    emit('toast', `已写入事件 ${targetIncId} 跟进说明${iocHint}`, 'success');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '写入事件跟进失败', 'warn');
  } finally {
    writebackBusy.value = false;
  }
}

function triggerSlashTemplatePicker() {
  slashDismissed.value = false;
  if (!inputValue.value.trimStart().startsWith('/')) {
    const existing = inputValue.value.trim();
    inputValue.value = existing ? `/ ${existing}` : '/';
  }
}

async function generatePlaybookDraftFromConversation(customPrompt?: string) {
  const convBg = buildConversationBackground();
  const promptText =
    (customPrompt || '').trim() ||
    convBg ||
    `请将当前会话「${activeConversation.value?.title || '安全告警研判'}」编排为自动化 SOAR 处置剧本`;
  generatingPlaybookDraft.value = true;
  try {
    const res = await platformApi.aiAssistPlaybook({
      prompt: promptText,
      agent: activeAgent.value?.name || 'incident-triage',
      auto_save: false,
    });
    playbookDraft.value = res;
    emit('toast', `已由智能体生成剧本草稿「${res.name}」（${res.dsl.nodes.length} 节点）`, 'success');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '生成剧本草稿失败', 'warn');
  } finally {
    generatingPlaybookDraft.value = false;
  }
}

function openDraftInPlaybookStudio() {
  if (!playbookDraft.value) return;
  emit('promote-playbook', {
    action: 'ai-draft',
    draftName: playbookDraft.value.name,
    draftCategory: playbookDraft.value.category,
    draftDescription: playbookDraft.value.description,
    draftDsl: playbookDraft.value.dsl,
  });
}

async function saveAndRunDraftFromChat() {
  if (!playbookDraft.value) return;
  try {
    const created = await platformApi.createPlaybook({
      name: playbookDraft.value.name,
      category: playbookDraft.value.category,
      description: playbookDraft.value.description,
      status: 'published',
      dsl: playbookDraft.value.dsl,
    });
    const runRes = await platformApi.runPlaybook(created.playbook.id, {
      trigger_source: 'manual',
    });
    emit('toast', `已保存剧本并启动 DBOS 持久化实例 ${runRes.run.id}`, 'success');
    emit('promote-playbook', {
      action: 'run-detail',
      runId: runRes.run.id,
    });
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '保存并运行剧本失败', 'warn');
  }
}

async function handleSend(val?: string) {
  const text = (typeof val === 'string' ? val : inputValue.value).trim();
  if (!text) return;

  // Intercept `/playbook <prompt>` slash command for AI Playbook Orchestration
  if (/^\/playbook(\s+|$)/i.test(text) && !slashDismissed.value) {
    const pbGoal = text.replace(/^\/playbook\s*/i, '').trim();
    inputValue.value = '';
    await generatePlaybookDraftFromConversation(pbGoal);
    return;
  }

  // Intercept slash command when matching a collaboration task template
  if (text.startsWith('/') && !slashDismissed.value) {
    const matched = slashFilteredTemplates.value[0];
    if (matched) {
      promoteConversationWithTemplate(
        matched,
        parsedSlashInput.value.customGoal
      );
      return;
    }
  }

  const ok = await store.sendMessage(text);
  if (ok) {
    inputValue.value = '';
    scrollToBottom();
  }
}

function handleCancelTurn() {
  store.cancelTurn();
}

function openConversation(convId: string) {
  store.openConversation(convId, true);
}

async function toggleToolFullOutput(msgId: string) {
  await store.toggleToolFullOutput(msgId);
}

onMounted(async () => {
  store.acquireConnection();
  loadSwarmTemplates();
  const initial = props.initialProfile;
  if (initial) {
    emit('consumed-initial-profile');
  }
  await store.ensureInitialized(initial);
  scrollToBottom();
});

onUnmounted(() => {
  store.releaseConnection();
});
</script>

<template>
  <div class="flex-1 flex min-w-0 min-h-0 overflow-hidden">
    <!-- Left Column: Session History (TinyRobot TrHistory) -->
    <aside
      class="w-[272px] shrink-0 bg-white dark:bg-[#181b22] border-r border-slate-200 dark:border-[#2a2f3c] flex flex-col min-h-0"
    >
      <div class="p-3 border-b border-slate-200 dark:border-[#2a2f3c] space-y-2.5">
        <div class="flex items-center gap-1.5">
          <select
            v-model="selectedNewAgent"
            class="flex-1 min-w-0 h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] bg-slate-50 dark:bg-[#14171d] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
          >
            <option
              v-for="ag in agents"
              :key="ag.name"
              :value="ag.name"
            >
              {{ ag.display_name }}
              ({{ ag.runtime_status === 'running' ? '运行中' : '按需' }})
            </option>
          </select>
          <button
            type="button"
            class="h-8 px-2.5 rounded-md bg-[#1476ff] hover:bg-[#0f64de] text-white text-[12.5px] font-medium inline-flex items-center gap-1 shrink-0"
            @click="handleCreateConversation()"
          >
            <Plus class="w-3.5 h-3.5" />
            新建
          </button>
        </div>

        <div class="relative">
          <Search
            class="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2"
          />
          <input
            v-model="sessionSearch"
            type="text"
            placeholder="检索会话标题 / 告警或工单 ID..."
            class="w-full h-8 pl-8 pr-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-slate-50 dark:bg-[#14171d] text-[12px] focus:outline-none focus:border-[#1476ff]"
          />
        </div>

        <!-- Deep-link Quick Entry Demo -->
        <div class="flex items-center gap-1.5 pt-0.5">
          <button
            type="button"
            class="flex-1 h-7 px-2 rounded border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[11px] text-slate-600 dark:text-slate-300 inline-flex items-center justify-center gap-1"
            title="模拟从告警中心深链跳转并预填上下文"
            @click="
              handleCreateConversation(
                'incident-triage',
                'alert',
                'ALERT-20261128-099'
              )
            "
          >
            <Link2 class="w-3 h-3 text-amber-500" />
            告警深链
          </button>
          <button
            type="button"
            class="flex-1 h-7 px-2 rounded border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[11px] text-slate-600 dark:text-slate-300 inline-flex items-center justify-center gap-1"
            title="模拟从工单系统深链跳转并预填上下文"
            @click="
              handleCreateConversation(
                'sec-product-ops',
                'ticket',
                'TKT-2026-904'
              )
            "
          >
            <Link2 class="w-3 h-3 text-[#1476ff]" />
            工单深链
          </button>
        </div>
      </div>

      <div class="flex-1 min-h-0 overflow-y-auto px-2 py-2">
        <div
          v-if="loadingList"
          class="py-8 text-center text-[12px] text-slate-400"
        >
          正在加载会话列表...
        </div>
        <div
          v-else-if="groupedHistoryData.length === 0"
          class="py-8 text-center text-[12px] text-slate-400"
        >
          暂无活跃会话，请点击上方「新建」
        </div>
        <TrHistory
          v-else
          :data="groupedHistoryData"
          :selected="activeConvId"
          @item-click="(item: SecOpsHistoryItem) => (activeConvId = item.id)"
        >
          <template #item-prefix="{ item }">
            <MessageSquare class="w-3.5 h-3.5 text-slate-400 shrink-0" />
          </template>
          <template #item-title="{ item }">
            <div class="min-w-0 flex-1">
              <div class="text-[12.5px] font-medium truncate">
                {{ item.title }}
              </div>
              <div class="text-[11px] text-slate-400 truncate">
                {{ item.agentLabel }}
              </div>
            </div>
          </template>
        </TrHistory>
      </div>
    </aside>

    <!-- Main Conversation Stage -->
    <section class="flex-1 flex flex-col min-w-0 min-h-0 bg-[#f5f7fb] dark:bg-[#111318]">
      <!-- Conversation Top Header -->
      <div
        class="h-12 shrink-0 px-5 bg-white dark:bg-[#181b22] border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-3"
      >
        <div class="flex items-center gap-2.5 min-w-0">
          <span class="font-semibold text-[14px] truncate">
            {{ activeConversation?.title || '安全运营多 Agent 工作台' }}
          </span>
          <span
            v-if="activeAgent"
            class="px-2 py-0.5 rounded text-[11.5px] font-medium bg-[#1476ff]/10 text-[#1476ff] dark:bg-[#3b8bff]/15 dark:text-[#7ab2ff] shrink-0"
          >
            {{ activeAgent.display_name }} · {{ activeAgent.name }}
          </span>
          <span
            v-if="activeAgent"
            :class="[
              'px-2 py-0.5 rounded text-[11px] shrink-0',
              activeAgent.runtime_status === 'running'
                ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300'
                : activeAgent.runtime_status === 'pending_recycle'
                  ? 'bg-amber-50 text-amber-700 dark:bg-amber-950/40 dark:text-amber-300'
                  : 'bg-slate-100 text-slate-600 dark:bg-[#232836] dark:text-slate-300',
            ]"
          >
            {{
              activeAgent.runtime_status === 'running'
                ? 'Agno 就绪'
                : activeAgent.runtime_status === 'pending_recycle'
                  ? '配置待排空生效'
                  : '首次使用时加载角色'
            }}
          </span>
        </div>

        <div class="flex items-center gap-2 shrink-0">
          <button
            type="button"
            class="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] bg-amber-50 dark:bg-amber-950/30 text-amber-700 dark:text-amber-300 border border-amber-200/70 dark:border-amber-800/40 hover:bg-amber-100/70"
            title="当前为 v1.2 YOLO 模式：无审批拦截，全部工具调用记入 permission_log"
            @click="emit('open-audit')"
          >
            <ShieldAlert class="w-3.5 h-3.5" />
            <span>YOLO 自动放行 · 全量审计</span>
          </button>

          <button
            v-if="activeConversation"
            type="button"
            :disabled="promotingIncident"
            class="h-7 px-2.5 rounded border border-slate-200 dark:border-[#323846] text-[12px] text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-[#222733] inline-flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
            title="将当前研判对话一键升级并沉淀为安全事件 Case"
            @click="promoteConversationToIncident"
          >
            <Loader2 v-if="promotingIncident" class="w-3.5 h-3.5 animate-spin" />
            <ShieldAlert v-else class="w-3.5 h-3.5 text-amber-500" />
            <span>升级为事件</span>
          </button>

          <div v-if="activeConversation" class="relative">
            <button
              type="button"
              class="h-7 px-2.5 rounded border border-slate-200 dark:border-[#323846] text-[12px] text-[#1476ff] dark:text-[#6ea8ff] hover:bg-[#1476ff]/8 inline-flex items-center gap-1 whitespace-nowrap"
              title="按协作任务模板将当前会话转为多智能体协同任务"
              @click="showTopTemplateMenu = !showTopTemplateMenu"
            >
              <Network class="w-3.5 h-3.5" />
              <span>转协作任务</span>
              <ChevronDown class="w-3.5 h-3.5" />
            </button>

            <!-- Topbar Template Selector Popover -->
            <div
              v-if="showTopTemplateMenu"
              class="absolute right-0 top-9 w-80 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] shadow-xl z-30 overflow-hidden"
            >
              <div
                class="px-3 py-2 border-b border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] flex items-center justify-between"
              >
                <span class="text-[11.5px] font-medium text-slate-700 dark:text-slate-200">
                  选择任务模板并带入当前对话上下文
                </span>
                <button
                  type="button"
                  class="text-slate-400 hover:text-slate-600"
                  @click="showTopTemplateMenu = false"
                >
                  <X class="w-3.5 h-3.5" />
                </button>
              </div>

              <div class="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-[#232836]">
                <button
                  v-for="tpl in swarmTemplates"
                  :key="tpl.id"
                  type="button"
                  class="w-full text-left px-3.5 py-2.5 hover:bg-slate-50 dark:hover:bg-[#1e2330] transition-colors space-y-0.5"
                  @click="promoteConversationWithTemplate(tpl)"
                >
                  <div class="flex items-center justify-between gap-2">
                    <span class="text-[12.5px] font-medium text-slate-900 dark:text-slate-100 truncate">
                      {{ tpl.name }}
                    </span>
                    <span class="text-[11px] text-slate-400 tabular-nums shrink-0">
                      {{ tpl.category || tpl.label }} · {{ tpl.default_workers.length }} 节点
                    </span>
                  </div>
                  <p class="text-[11px] text-slate-500 dark:text-slate-400 line-clamp-2 leading-relaxed">
                    {{ tpl.description }}
                  </p>
                </button>
              </div>

              <div
                class="px-3 py-2 border-t border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] flex items-center justify-between"
              >
                <button
                  type="button"
                  class="text-[11.5px] text-[#1476ff] hover:underline"
                  @click="promoteConversationWithTemplate(null)"
                >
                  使用默认配置直接打开抽屉 →
                </button>
              </div>
            </div>
          </div>

          <button
            v-if="activeConversation"
            type="button"
            data-testid="chat-promote-playbook-btn"
            :disabled="generatingPlaybookDraft"
            class="h-7 px-2.5 rounded border border-violet-300 dark:border-violet-800/60 bg-violet-50/70 dark:bg-violet-950/30 text-[12px] text-violet-700 dark:text-violet-300 hover:bg-violet-100/80 inline-flex items-center gap-1 whitespace-nowrap"
            title="调用智能体将当前会话上下文一键编排为 DBOS 自动化剧本"
            @click="generatePlaybookDraftFromConversation()"
          >
            <Loader2 v-if="generatingPlaybookDraft" class="w-3.5 h-3.5 animate-spin" />
            <Workflow v-else class="w-3.5 h-3.5" />
            <span>{{ generatingPlaybookDraft ? '编排中...' : '转剧本编排' }}</span>
          </button>

          <button
            v-if="activeConversation"
            type="button"
            class="h-7 px-2.5 rounded border border-slate-200 dark:border-[#323846] text-[12px] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-[#222733] inline-flex items-center gap-1"
            @click="handleArchiveActive"
          >
            <Archive class="w-3.5 h-3.5" />
            归档
          </button>
        </div>
      </div>

      <!-- Cold-Start / Error Banners -->
      <div
        v-if="runtimeNotice"
        class="px-5 py-2 bg-blue-50 dark:bg-blue-950/30 border-b border-blue-200/70 dark:border-blue-800/40 text-[12.5px] text-blue-700 dark:text-blue-300 flex items-center gap-2 shrink-0"
      >
        <Loader2 class="w-3.5 h-3.5 animate-spin shrink-0" />
        <span>{{ runtimeNotice }}</span>
      </div>
      <div
        v-if="wsErrorBanner"
        class="px-5 py-2.5 bg-rose-50 dark:bg-rose-950/30 border-b border-rose-200/70 dark:border-rose-800/40 text-[12.5px] text-rose-700 dark:text-rose-300 flex items-center justify-between gap-2 shrink-0"
      >
        <div class="flex items-center gap-2">
          <AlertTriangle class="w-4 h-4 shrink-0" />
          <span>
            <strong>[{{ wsErrorBanner.code }}]</strong> {{ wsErrorBanner.message }}
          </span>
        </div>
        <button
          type="button"
          class="text-[12px] underline"
          @click="wsErrorBanner = null"
        >
          关闭
        </button>
      </div>

      <!-- Message Stream -->
      <div
        ref="bubbleListRef"
        class="flex-1 min-h-0 overflow-y-auto px-6 py-5"
      >
        <div class="max-w-4xl mx-auto space-y-4">
          <div
            v-if="loadingMessages"
            class="py-12 text-center text-[13px] text-slate-400"
          >
            正在从桥接层本地库回放历史消息...
          </div>

          <div
            v-else-if="messages.length === 0"
            class="py-10 flex flex-col items-center text-center gap-5"
          >
            <div class="space-y-1.5">
              <h3 class="text-[16px] font-semibold">
                {{ activeAgent?.display_name || '安全运营智能体' }} 已就绪
              </h3>
              <p class="text-[13px] text-slate-500 dark:text-slate-400 max-w-lg">
                {{ activeAgent?.description || '支持基于 OpenViking 知识库与最小化只读工具集开展流式安全分析。' }}
              </p>
            </div>
            <TrPrompts
              :items="starterPrompts"
              wrap
              @item-click="(_ev: MouseEvent, item: PromptProps) => handleSend(String(item.description || item.label || ''))"
            />
          </div>

          <template v-else>
            <div
              v-for="msg in messages"
              :key="msg.id"
              class="space-y-2"
            >
              <!-- Tool Call Card (collapsed summary by default; full output fetched on demand) -->
              <div
                v-if="msg.event_type === 'tool_call'"
                class="ml-10 rounded-lg bg-white dark:bg-[#1a1e28] border border-slate-200 dark:border-[#2e3545] overflow-hidden"
              >
                <div
                  class="px-3.5 py-2.5 flex items-center justify-between gap-2 text-[12.5px]"
                >
                  <div class="flex items-center gap-2 min-w-0">
                    <Wrench class="w-3.5 h-3.5 text-[#1476ff] shrink-0" />
                    <span class="font-mono font-semibold text-slate-800 dark:text-slate-100">
                      {{ msg.tool_name }}
                    </span>
                    <span
                      v-if="msg.status === 'running'"
                      class="inline-flex items-center gap-1 text-[11.5px] text-blue-600 dark:text-blue-400"
                    >
                      <Loader2 class="w-3 h-3 animate-spin" />
                      执行中
                    </span>
                    <span
                      v-else
                      class="inline-flex items-center gap-1 text-[11.5px] text-emerald-600 dark:text-emerald-400"
                    >
                      <CheckCircle2 class="w-3 h-3" />
                      已放行完成
                    </span>
                    <span class="text-[11.5px] text-slate-400 truncate hidden sm:inline">
                      {{ msg.args_summary }}
                    </span>
                  </div>

                  <button
                    v-if="msg.has_full_output"
                    type="button"
                    class="inline-flex items-center gap-1 text-[11.5px] text-[#1476ff] hover:underline shrink-0"
                    @click="toggleToolFullOutput(msg.id)"
                  >
                    <FileJson class="w-3.5 h-3.5" />
                    <span>{{ expandedTools[msg.id] ? '收起全文' : '按需查看全文' }}</span>
                    <ChevronDown v-if="expandedTools[msg.id]" class="w-3.5 h-3.5" />
                    <ChevronRight v-else class="w-3.5 h-3.5" />
                  </button>
                </div>

                <div
                  class="px-3.5 pb-2.5 text-[12px] text-slate-600 dark:text-slate-300"
                >
                  {{ msg.result_summary }}
                </div>

                <div
                  v-if="expandedTools[msg.id]"
                  class="px-3.5 py-2.5 border-t border-slate-200 dark:border-[#2e3545] bg-slate-50 dark:bg-[#13161e]"
                >
                  <div
                    v-if="loadingToolOutput[msg.id]"
                    class="text-[12px] text-slate-400"
                  >
                    正在按需拉取工具完整输出...
                  </div>
                  <pre
                    v-else
                    class="text-[11.5px] font-mono whitespace-pre-wrap break-all text-slate-700 dark:text-slate-200 max-h-60 overflow-y-auto"
                  >{{ fullToolOutputs[msg.id] }}</pre>
                </div>
              </div>

              <!-- Standard User / Assistant Bubble (TinyRobot TrBubble) -->
              <div v-else class="space-y-1.5">
                <TrBubble
                  :role="msg.role"
                  :placement="msg.role === 'user' ? 'end' : 'start'"
                  :avatar="msg.role === 'user' ? userAvatarNode : botAvatarNode"
                  shape="corner"
                >
                  <div class="text-[13.5px] leading-6">
                    <MessageContent :text="msg.content || ''" />
                  </div>
                </TrBubble>

                <!-- One-click Write-back to Incident Follow-up Notes -->
                <div
                  v-if="msg.role === 'assistant' && msg.content && msg.content.trim() && !isStreaming"
                  class="ml-10 flex flex-wrap items-center gap-2 text-[11.5px]"
                >
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 dark:border-[#2e3545] bg-white dark:bg-[#1a1e28] text-slate-600 dark:text-slate-300 hover:border-[#1476ff] hover:text-[#1476ff] transition-colors"
                    @click="toggleMessageWriteback(msg.id)"
                  >
                    <FilePlus2 class="w-3 h-3" />
                    <span>
                      {{
                        linkedIncidentId
                          ? `写入事件 ${linkedIncidentId} 跟进`
                          : '写入事件跟进说明'
                      }}
                    </span>
                  </button>

                  <button
                    v-if="writtenNoteMap[msg.id]"
                    type="button"
                    class="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 hover:underline"
                    @click="emit('promote-incident', { action: 'open', incidentId: writtenNoteMap[msg.id].incidentId })"
                  >
                    <CheckCircle2 class="w-3 h-3" />
                    <span>已写入 {{ writtenNoteMap[msg.id].incidentId }} · 查看事件 →</span>
                  </button>
                </div>

                <!-- Inline Write-back Picker -->
                <div
                  v-if="writebackMsgId === msg.id"
                  class="ml-10 p-2.5 rounded-lg border border-[#1476ff]/30 bg-white dark:bg-[#1a1e28] shadow-xs flex flex-wrap items-center gap-2 text-[12px]"
                >
                  <template v-if="linkedIncidentId">
                    <span class="font-mono text-[11.5px] text-slate-500">
                      目标事件：{{ linkedIncidentId }}
                    </span>
                  </template>
                  <template v-else>
                    <span v-if="writebackLoadingList" class="text-[11.5px] text-slate-400">
                      正在加载进行中事件...
                    </span>
                    <select
                      v-else
                      v-model="writebackIncidentId"
                      class="h-7 px-2 rounded border border-slate-200 dark:border-[#323846] bg-slate-50 dark:bg-[#14171d] text-[11.5px] max-w-[240px]"
                    >
                      <option v-if="writebackCandidates.length === 0" value="">暂无进行中事件</option>
                      <option
                        v-for="inc in writebackCandidates"
                        :key="inc.id"
                        :value="inc.id"
                      >
                        {{ inc.id }} · {{ inc.title }}
                      </option>
                    </select>
                  </template>

                  <select
                    v-model="writebackNoteType"
                    class="h-7 px-2 rounded border border-slate-200 dark:border-[#323846] bg-slate-50 dark:bg-[#14171d] text-[11.5px]"
                  >
                    <option value="triage_result">研判结果</option>
                    <option value="remediation_result">处理结果</option>
                    <option value="manual_note">人工跟进</option>
                    <option value="handoff">交接/升级说明</option>
                  </select>

                  <button
                    type="button"
                    :disabled="writebackBusy || (!linkedIncidentId && !writebackIncidentId)"
                    class="h-7 px-2.5 rounded bg-[#1476ff] hover:bg-[#0f64de] text-white text-[11.5px] font-medium inline-flex items-center gap-1 disabled:opacity-50"
                    @click="submitMessageWriteback(msg.id, msg.content || '')"
                  >
                    <Loader2 v-if="writebackBusy" class="w-3 h-3 animate-spin" />
                    <span>确认写入</span>
                  </button>
                  <button
                    type="button"
                    class="h-7 px-2 text-[11.5px] text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                    @click="writebackMsgId = null"
                  >
                    取消
                  </button>
                </div>
              </div>
            </div>
          </template>
        </div>
      </div>

      <!-- Minimal Composer (TinyRobot TrSender; no attachments/voice/extensions/context-usage) -->
      <div
        class="shrink-0 px-6 pb-4 pt-2 bg-[#f5f7fb] dark:bg-[#111318]"
      >
        <div class="max-w-4xl mx-auto">
          <div
            v-if="isStreaming"
            class="mb-2 flex items-center justify-center"
          >
            <button
              type="button"
              class="inline-flex items-center gap-1.5 h-8 px-3.5 rounded-md bg-white dark:bg-[#1d212c] border border-slate-300 dark:border-[#394152] text-[12.5px] font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 shadow-xs"
              @click="handleCancelTurn"
            >
              <Square class="w-3 h-3 fill-current" />
              停止生成（中断当前回合）
            </button>
          </div>

          <!-- Inline AI Playbook Draft Preview Card -->
          <div
            v-if="playbookDraft"
            data-testid="chat-playbook-draft-card"
            class="mb-2.5 p-3.5 rounded-xl bg-white dark:bg-[#181b22] border-2 border-violet-300 dark:border-violet-800/70 shadow-md space-y-2.5"
          >
            <div class="flex items-center justify-between gap-2">
              <div class="flex items-center gap-2 min-w-0">
                <span class="px-2 py-0.5 rounded bg-violet-100 dark:bg-violet-950/60 text-violet-800 dark:text-violet-300 text-[11px] font-semibold">
                  ✨ AI 剧本编排草稿 (DBOS DAG)
                </span>
                <span class="text-[13px] font-bold text-slate-900 dark:text-slate-100 truncate">
                  {{ playbookDraft.name }}
                </span>
                <span class="text-[11px] text-slate-500 font-mono">
                  {{ playbookDraft.dsl.nodes.length }} 节点 · {{ playbookDraft.dsl.edges.length }} 连线
                </span>
              </div>
              <button
                type="button"
                class="text-xs text-slate-400 hover:text-slate-700"
                @click="playbookDraft = null"
              >
                ✕
              </button>
            </div>

            <div class="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span
                v-for="node in playbookDraft.dsl.nodes"
                :key="node.id"
                class="px-2 py-0.5 rounded border border-slate-200 dark:border-[#2e3545] bg-slate-50 dark:bg-[#13161e] text-slate-700 dark:text-slate-200 font-medium"
              >
                {{ node.label }}
              </span>
            </div>

            <div class="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                data-testid="chat-open-playbook-studio-btn"
                class="px-3 py-1.5 rounded-lg border border-violet-600 text-violet-700 dark:text-violet-300 hover:bg-violet-50 text-xs font-medium"
                @click="openDraftInPlaybookStudio"
              >
                在 Vue Flow 画布中打开编辑
              </button>
              <button
                type="button"
                data-testid="chat-save-run-playbook-btn"
                class="px-3 py-1.5 rounded-lg bg-violet-600 hover:bg-violet-700 text-white text-xs font-semibold"
                @click="saveAndRunDraftFromChat"
              >
                ▶ 一键保存并启动剧本
              </button>
            </div>
          </div>

          <!-- Floating "/" Slash Command Template Menu -->
          <div
            v-if="isSlashCommandMode"
            class="mb-2 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] shadow-lg overflow-hidden"
          >
            <div
              class="px-3.5 py-2 border-b border-slate-200 dark:border-[#2a2f3c] bg-slate-50/70 dark:bg-[#14171f] flex items-center justify-between gap-2 text-[11.5px]"
            >
              <div class="flex items-center gap-1.5 text-slate-700 dark:text-slate-200 font-medium">
                <FileText class="w-3.5 h-3.5 text-[#1476ff]" />
                <span>
                  按模板发起多智能体协作任务（可输入 <code class="font-mono text-[#1476ff]">/关键词 一句话目标</code>，按 Enter 确认）
                </span>
              </div>
              <button
                type="button"
                class="text-slate-400 hover:text-slate-600 text-[11px]"
                @click="slashDismissed = true"
              >
                切回普通发送
              </button>
            </div>

            <div
              v-if="slashFilteredTemplates.length === 0"
              class="px-4 py-3 text-[12px] text-slate-500"
            >
              未匹配到包含「{{ parsedSlashInput.keyword }}」的任务模板，可点击右侧「切回普通发送」或换个关键词。
            </div>

            <div
              v-else
              class="max-h-56 overflow-y-auto divide-y divide-slate-100 dark:divide-[#232836]"
            >
              <button
                v-for="(tpl, idx) in slashFilteredTemplates"
                :key="tpl.id"
                type="button"
                :class="[
                  'w-full text-left px-3.5 py-2.5 transition-colors flex items-start justify-between gap-3',
                  idx === 0
                    ? 'bg-[#1476ff]/6 dark:bg-[#1476ff]/12'
                    : 'hover:bg-slate-50 dark:hover:bg-[#1e2330]',
                ]"
                @click="
                  promoteConversationWithTemplate(
                    tpl,
                    parsedSlashInput.customGoal
                  )
                "
              >
                <div class="min-w-0 flex-1 space-y-0.5">
                  <div class="flex items-center gap-2">
                    <span class="text-[12.5px] font-medium text-slate-900 dark:text-slate-100">
                      {{ tpl.name }}
                    </span>
                    <span class="text-[11px] font-mono text-slate-400">
                      /{{ tpl.id }}
                    </span>
                  </div>
                  <div class="text-[11.5px] text-slate-500 dark:text-slate-400 truncate">
                    {{
                      parsedSlashInput.customGoal
                        ? `将带入自定义目标：${parsedSlashInput.customGoal}`
                        : tpl.description
                    }}
                  </div>
                </div>
                <span class="text-[11px] text-slate-400 tabular-nums shrink-0 mt-0.5">
                  {{ tpl.category || tpl.label }} · {{ tpl.default_workers.length }} Worker · {{ tpl.default_criteria.length }} 项标准
                </span>
              </button>
            </div>
          </div>

          <TrSender
            v-model="inputValue"
            mode="multiple"
            :auto-size="{ minRows: 2, maxRows: 5 }"
            :loading="isStreaming"
            :disabled="syncingHistory || loadingMessages"
            placeholder="输入安全告警、资产主机或运维咨询问题（输入 / 可直接按任务模板发起多智能体协作任务）..."
            @submit="handleSend"
          >
            <template #footer>
              <div
                class="flex items-center justify-between text-[11.5px] text-slate-400 pt-1"
              >
                <div class="flex items-center gap-3">
                  <div class="flex items-center gap-1.5">
                    <Clock class="w-3 h-3" />
                    <span>
                      WS 通道：{{
                        syncingHistory
                          ? '正在同步历史消息...'
                          : wsState === 'open'
                            ? '已连接（seq 游标防丢帧）'
                            : wsState === 'reconnecting'
                              ? '断线重连中...'
                              : '准备中'
                      }}
                    </span>
                  </div>
                  <button
                    type="button"
                    class="inline-flex items-center gap-1 text-[#1476ff] dark:text-[#6ea8ff] hover:underline"
                    title="在当前会话中按模板快速创建多智能体协作任务"
                    @click="triggerSlashTemplatePicker"
                  >
                    <FileText class="w-3 h-3" />
                    <span>/ 按模板创建协作任务</span>
                  </button>
                  <button
                    type="button"
                    data-testid="chat-footer-playbook-btn"
                    class="inline-flex items-center gap-1 text-violet-600 dark:text-violet-400 hover:underline"
                    title="使用 /playbook 指令通过智能体编排 SOAR 剧本"
                    @click="inputValue = '/playbook 请编排高危告警研判与人工审批封禁剧本'"
                  >
                    <Workflow class="w-3 h-3" />
                    <span>/playbook 智能体编排剧本</span>
                  </button>
                </div>
                <button
                  v-if="activeConvId"
                  type="button"
                  class="inline-flex items-center gap-1 hover:text-[#1476ff]"
                  @click="openConversation(activeConvId)"
                >
                  <RefreshCw class="w-3 h-3" />
                  重新同步历史
                </button>
              </div>
            </template>
          </TrSender>
        </div>
      </div>
    </section>
  </div>
</template>
