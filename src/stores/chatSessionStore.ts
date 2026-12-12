import { computed, ref, watch } from 'vue';
import { platformApi } from '../api/endpoints';
import { PlatformHttpError } from '../api/http';
import { ConversationWsClient } from '../api/wsClient';
import {
  formatMessageWithPageContext,
  type CapturedPageContext,
} from '../services/pageContext';
import type {
  ConversationItem,
  MessageItem,
  WorkbenchAgentItem,
  WsDownstreamEvent,
} from '../types';

type ToastFn = (msg: string, type?: 'info' | 'success' | 'warn') => void;

const agents = ref<WorkbenchAgentItem[]>([]);
const conversations = ref<ConversationItem[]>([]);
const activeConvId = ref<string>('');
const selectedNewAgent = ref<string>('incident-triage');
const messages = ref<MessageItem[]>([]);
const loadingList = ref(false);
const loadingMessages = ref(false);
const initialized = ref(false);

const wsState = ref<'connecting' | 'open' | 'reconnecting' | 'closed'>('closed');
const runtimeNotice = ref<string | null>(null);
const wsErrorBanner = ref<{ code: string; message: string } | null>(null);
const isStreaming = ref(false);
const syncingHistory = ref(false);

const expandedTools = ref<Record<string, boolean>>({});
const fullToolOutputs = ref<Record<string, string>>({});
const loadingToolOutput = ref<Record<string, boolean>>({});
const messageVersion = ref(0);

let wsClient: ConversationWsClient | null = null;
let connectedConvId = '';
let lastKnownSeq = 0;
let openRequestSeq = 0;
let wasWsDisconnected = false;
let activeConsumers = 0;
let toastHandler: ToastFn | null = null;
let initPromise: Promise<void> | null = null;

function notify(msg: string, type: 'info' | 'success' | 'warn' = 'info') {
  toastHandler?.(msg, type);
}

const activeConversation = computed(
  () =>
    conversations.value.find((c) => c.id === activeConvId.value) ||
    conversations.value[0]
);

const activeAgent = computed(() =>
  agents.value.find((a) => a.name === activeConversation.value?.profile)
);

function disconnectWs() {
  if (wsClient) {
    wsClient.close();
    wsClient = null;
  }
  connectedConvId = '';
  wasWsDisconnected = false;
  syncingHistory.value = false;
  wsState.value = 'closed';
  isStreaming.value = false;
  runtimeNotice.value = null;
}

function mergeHistoryMessages(
  existing: MessageItem[],
  incoming: MessageItem[],
  incomingLastSeq: number
): MessageItem[] {
  const byId = new Map<string, MessageItem>();
  for (const item of incoming) {
    byId.set(item.id, item);
  }
  for (const item of existing) {
    if (byId.has(item.id)) continue;
    const isOptimistic = item.id.startsWith('local-');
    if (isOptimistic && item.seq <= incomingLastSeq) continue;
    if (item.seq > incomingLastSeq) {
      byId.set(item.id, item);
    }
  }
  return Array.from(byId.values()).sort((a, b) => a.seq - b.seq);
}

async function refreshAgents() {
  try {
    const res = await platformApi.listEnabledAgents();
    agents.value = res.items;
    if (
      agents.value.length > 0 &&
      !agents.value.some((a) => a.name === selectedNewAgent.value)
    ) {
      selectedNewAgent.value = agents.value[0].name;
    }
  } catch {
    // ignore transient refresh failure
  }
}

async function refreshConversations() {
  try {
    const convRes = await platformApi.listConversations(false);
    conversations.value = convRes.items;
    if (
      activeConvId.value &&
      !conversations.value.some((c) => c.id === activeConvId.value)
    ) {
      activeConvId.value = conversations.value[0]?.id || '';
    } else if (!activeConvId.value && conversations.value.length > 0) {
      activeConvId.value = conversations.value[0].id;
    }
  } catch (err) {
    notify(
      err instanceof Error ? err.message : '刷新会话列表失败',
      'warn'
    );
  }
}

function maybeReleaseIdleConnection() {
  if (activeConsumers <= 0 && !isStreaming.value) {
    disconnectWs();
  }
}

function handleWsEvent(event: WsDownstreamEvent, convId: string) {
  if (activeConvId.value !== convId) return;
  if (event.type === 'pong') return;
  if (typeof event.seq === 'number' && event.seq > 0) {
    if (event.seq <= lastKnownSeq) return;
    lastKnownSeq = event.seq;
  }

  if (event.type === 'status') {
    if (event.state === 'agent_starting') {
      runtimeNotice.value = event.message;
    } else if (event.state === 'interrupted') {
      runtimeNotice.value = event.message;
      isStreaming.value = false;
      maybeReleaseIdleConnection();
    } else {
      runtimeNotice.value = null;
    }
    refreshAgents();
    return;
  }

  if (event.type === 'error') {
    isStreaming.value = false;
    runtimeNotice.value = null;
    wsErrorBanner.value = { code: event.code, message: event.message };
    notify(`[${event.code}] ${event.message}`, 'warn');
    maybeReleaseIdleConnection();
    return;
  }

  if (event.type === 'tool_call_start') {
    const exists = messages.value.find((m) => m.id === event.message_id);
    if (!exists) {
      messages.value = [
        ...messages.value,
        {
          id: event.message_id,
          conversation_id: convId,
          seq: event.seq,
          role: 'assistant',
          event_type: 'tool_call',
          call_id: event.call_id,
          tool_name: event.tool_name,
          args_summary: event.args_summary,
          status: 'running',
          result_summary: '工具执行中（已记录调用）...',
          has_full_output: false,
        },
      ];
      messageVersion.value += 1;
    }
    return;
  }

  if (event.type === 'tool_call_end') {
    const idx = messages.value.findIndex((m) => m.id === event.message_id);
    const updated: MessageItem = {
      id: event.message_id,
      conversation_id: convId,
      seq: event.seq,
      role: 'assistant',
      event_type: 'tool_call',
      call_id: event.call_id,
      tool_name: event.tool_name || messages.value[idx]?.tool_name || 'tool',
      args_summary: event.args_summary || messages.value[idx]?.args_summary || '',
      status: event.status,
      result_summary: event.result_summary,
      has_full_output: event.has_full_output,
    };
    if (idx >= 0) {
      messages.value = messages.value.map((m, i) => (i === idx ? updated : m));
    } else {
      messages.value = [...messages.value, updated];
    }
    messageVersion.value += 1;
    return;
  }

  if (event.type === 'text_delta') {
    const idx = messages.value.findIndex((m) => m.id === event.message_id);
    if (idx >= 0) {
      messages.value = messages.value.map((m, i) =>
        i === idx
          ? { ...m, seq: event.seq, content: (m.content || '') + event.delta }
          : m
      );
    } else {
      messages.value = [
        ...messages.value,
        {
          id: event.message_id,
          conversation_id: convId,
          seq: event.seq,
          role: 'assistant',
          event_type: 'text',
          content: event.delta,
        },
      ];
    }
    messageVersion.value += 1;
    return;
  }

  if (event.type === 'turn_end') {
    isStreaming.value = false;
    runtimeNotice.value = null;
    refreshAgents();
    maybeReleaseIdleConnection();
  }
}

async function handleWsStateChange(
  st: 'connecting' | 'open' | 'reconnecting' | 'closed',
  convId: string,
  reqSeq: number
) {
  if (reqSeq !== openRequestSeq || activeConvId.value !== convId) return;
  wsState.value = st;
  if (st === 'reconnecting') {
    wasWsDisconnected = true;
    syncingHistory.value = false;
    isStreaming.value = false;
    runtimeNotice.value = '连接已断开，正在尝试重连...';
    return;
  }
  if (st === 'open' && wasWsDisconnected) {
    wasWsDisconnected = false;
    isStreaming.value = false;
    syncingHistory.value = true;
    runtimeNotice.value = '连接已恢复，正在同步历史消息...';
    try {
      const res = await platformApi.getMessages(convId, 0);
      if (reqSeq !== openRequestSeq || activeConvId.value !== convId) return;
      messages.value = mergeHistoryMessages(
        messages.value,
        res.items,
        res.last_seq
      );
      lastKnownSeq = Math.max(lastKnownSeq, res.last_seq);
      wsClient?.updateLastSeq(lastKnownSeq);
      messageVersion.value += 1;
      runtimeNotice.value =
        '连接已恢复并同步已保存的历史消息；若上一轮未完成，请手动重新发送。';
    } catch {
      if (reqSeq !== openRequestSeq || activeConvId.value !== convId) return;
      runtimeNotice.value = '连接已恢复，请点击「重新同步历史」刷新消息。';
    } finally {
      if (reqSeq === openRequestSeq && activeConvId.value === convId) {
        syncingHistory.value = false;
      }
    }
  }
}

async function openConversation(convId: string, forceReload = false) {
  if (!convId) {
    disconnectWs();
    wsErrorBanner.value = null;
    messages.value = [];
    lastKnownSeq = 0;
    loadingMessages.value = false;
    return;
  }

  if (
    !forceReload &&
    connectedConvId === convId &&
    wsClient &&
    (wsState.value === 'open' || wsState.value === 'connecting')
  ) {
    return;
  }

  const reqSeq = ++openRequestSeq;
  disconnectWs();
  wsErrorBanner.value = null;
  if (connectedConvId !== convId || forceReload) {
    messages.value = [];
    lastKnownSeq = 0;
  }

  loadingMessages.value = true;
  try {
    const res = await platformApi.getMessages(convId, 0);
    if (reqSeq !== openRequestSeq || activeConvId.value !== convId) return;
    messages.value = res.items;
    lastKnownSeq = res.last_seq;
    messageVersion.value += 1;

    if (activeConsumers > 0) {
      connectedConvId = convId;
      wsClient = new ConversationWsClient(convId, lastKnownSeq, {
        onEvent: (ev) => {
          if (reqSeq !== openRequestSeq || activeConvId.value !== convId) return;
          handleWsEvent(ev, convId);
        },
        onConnectionState: (st) => {
          handleWsStateChange(st, convId, reqSeq);
        },
      });
      wsClient.connect();
    }
  } catch (err) {
    if (reqSeq !== openRequestSeq || activeConvId.value !== convId) return;
    notify(
      err instanceof Error ? err.message : '加载历史消息失败',
      'warn'
    );
  } finally {
    if (reqSeq === openRequestSeq) {
      loadingMessages.value = false;
    }
  }
}

watch(activeConvId, (id) => {
  if (activeConsumers > 0) {
    openConversation(id);
  } else if (!id) {
    disconnectWs();
    messages.value = [];
  }
});

async function createConversation(
  profileName?: string,
  sourceType: 'manual' | 'alert' | 'ticket' | 'incident' = 'manual',
  sourceId?: string
): Promise<ConversationItem | null> {
  const target = profileName || selectedNewAgent.value || agents.value[0]?.name;
  if (!target) return null;
  try {
    const { conversation } = await platformApi.createConversation({
      profile: target,
      source_type: sourceType,
      source_id: sourceId,
    });
    conversations.value = [conversation, ...conversations.value];
    activeConvId.value = conversation.id;
    notify(
      sourceId
        ? `已通过深链（${sourceType}:${sourceId}）创建会话并预填上下文`
        : '已新建会话',
      'success'
    );
    return conversation;
  } catch (err) {
    if (err instanceof PlatformHttpError) {
      wsErrorBanner.value = { code: err.code, message: err.message };
    }
    notify(err instanceof Error ? err.message : '新建会话失败', 'warn');
    return null;
  }
}

async function ensureInitialized(initialProfile?: string | null) {
  if (initialized.value) {
    if (
      initialProfile &&
      agents.value.some((a) => a.name === initialProfile)
    ) {
      selectedNewAgent.value = initialProfile;
      await createConversation(initialProfile);
    } else if (activeConvId.value && activeConsumers > 0 && !wsClient) {
      await openConversation(activeConvId.value);
    }
    return;
  }

  if (initPromise) {
    await initPromise;
    if (
      initialProfile &&
      agents.value.some((a) => a.name === initialProfile)
    ) {
      selectedNewAgent.value = initialProfile;
      await createConversation(initialProfile);
    }
    return;
  }

  initPromise = (async () => {
    loadingList.value = true;
    try {
      const [agRes, convRes] = await Promise.all([
        platformApi.listEnabledAgents(),
        platformApi.listConversations(false),
      ]);
      agents.value = agRes.items;
      conversations.value = convRes.items;
      if (agents.value.length > 0) {
        selectedNewAgent.value = agents.value[0].name;
      }

      const params = new URLSearchParams(window.location.search);
      const dlAgent = params.get('agent');
      const dlType = params.get('source_type') as 'alert' | 'ticket' | 'incident' | null;
      const dlId = params.get('source_id');
      if (dlType && dlId && (dlType === 'alert' || dlType === 'ticket' || dlType === 'incident')) {
        const targetProfile =
          dlAgent && agents.value.some((a) => a.name === dlAgent)
            ? dlAgent
            : agents.value[0]?.name || 'incident-triage';
        await createConversation(targetProfile, dlType, dlId);
        window.history.replaceState({}, '', window.location.pathname);
      } else if (
        initialProfile &&
        agents.value.some((a) => a.name === initialProfile)
      ) {
        selectedNewAgent.value = initialProfile;
        await createConversation(initialProfile);
      } else if (conversations.value.length > 0) {
        activeConvId.value = conversations.value[0].id;
      }
      initialized.value = true;
    } catch (err) {
      notify(
        err instanceof Error ? err.message : '加载工作台会话失败',
        'warn'
      );
    } finally {
      loadingList.value = false;
      initPromise = null;
    }
  })();

  await initPromise;
}

function acquireConnection() {
  activeConsumers += 1;
  if (activeConvId.value && (!wsClient || connectedConvId !== activeConvId.value)) {
    openConversation(activeConvId.value);
  }
}

function releaseConnection() {
  activeConsumers = Math.max(0, activeConsumers - 1);
  maybeReleaseIdleConnection();
}

async function waitForWsOpen(timeoutMs = 6000): Promise<boolean> {
  if (wsClient && wsState.value === 'open' && !loadingMessages.value) {
    return true;
  }
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    await new Promise((r) => setTimeout(r, 80));
    if (wsClient && wsState.value === 'open' && !loadingMessages.value) {
      return true;
    }
  }
  return false;
}

async function sendMessage(
  rawText: string,
  options?: { pageContext?: CapturedPageContext | null }
): Promise<boolean> {
  const trimmed = rawText.trim();
  if (!trimmed) return false;

  if (!activeConvId.value) {
    const created = await createConversation();
    if (!created) return false;
  }

  if (activeConsumers > 0 && (!wsClient || connectedConvId !== activeConvId.value)) {
    await openConversation(activeConvId.value);
  }

  if (loadingMessages.value || wsState.value === 'connecting') {
    await waitForWsOpen();
  }

  if (syncingHistory.value || loadingMessages.value) {
    notify('正在同步历史消息，请稍候发送...', 'warn');
    return false;
  }

  if (!wsClient || wsState.value !== 'open') {
    notify('WebSocket 尚未就绪，正在重连...', 'warn');
    return false;
  }

  const finalText = options?.pageContext
    ? formatMessageWithPageContext(trimmed, options.pageContext)
    : trimmed;

  wsErrorBanner.value = null;
  runtimeNotice.value = null;
  const optimisticId = `local-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  messages.value = [
    ...messages.value,
    {
      id: optimisticId,
      conversation_id: activeConvId.value,
      seq: lastKnownSeq + 1,
      role: 'user',
      event_type: 'text',
      content: finalText,
    },
  ];
  isStreaming.value = true;
  messageVersion.value += 1;
  wsClient.sendMessage(finalText);
  return true;
}

function cancelTurn() {
  wsClient?.cancelTurn();
  isStreaming.value = false;
  notify('已发送中断信号（取消当前回合）', 'info');
  maybeReleaseIdleConnection();
}

async function archiveActiveConversation() {
  const conv = activeConversation.value;
  if (!conv) return;
  try {
    await platformApi.archiveConversation(conv.id);
    conversations.value = conversations.value.filter((c) => c.id !== conv.id);
    activeConvId.value = conversations.value[0]?.id || '';
    notify(`已归档会话「${conv.title}」`, 'info');
  } catch (err) {
    notify(err instanceof Error ? err.message : '归档失败', 'warn');
  }
}

async function toggleToolFullOutput(msgId: string) {
  expandedTools.value[msgId] = !expandedTools.value[msgId];
  if (expandedTools.value[msgId] && !fullToolOutputs.value[msgId]) {
    loadingToolOutput.value[msgId] = true;
    try {
      const res = await platformApi.getToolFullOutput(msgId);
      fullToolOutputs.value[msgId] = res.output;
    } catch {
      fullToolOutputs.value[msgId] = '暂未获取到完整工具输出。';
    } finally {
      loadingToolOutput.value[msgId] = false;
    }
  }
}

export function useChatSessionStore() {
  return {
    // State
    agents,
    conversations,
    activeConvId,
    selectedNewAgent,
    messages,
    loadingList,
    loadingMessages,
    initialized,
    wsState,
    runtimeNotice,
    wsErrorBanner,
    isStreaming,
    syncingHistory,
    expandedTools,
    fullToolOutputs,
    loadingToolOutput,
    messageVersion,
    // Derived
    activeConversation,
    activeAgent,
    // Actions
    setToastHandler(fn: ToastFn) {
      toastHandler = fn;
    },
    ensureInitialized,
    acquireConnection,
    releaseConnection,
    refreshAgents,
    refreshConversations,
    openConversation,
    resyncActiveConversation: () => openConversation(activeConvId.value, true),
    selectConversation(convId: string) {
      activeConvId.value = convId;
    },
    createConversation,
    archiveActiveConversation,
    sendMessage,
    cancelTurn,
    toggleToolFullOutput,
    clearErrorBanner() {
      wsErrorBanner.value = null;
    },
  };
}
