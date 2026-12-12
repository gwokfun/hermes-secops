<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue';
import {
  BookOpen,
  ClipboardPaste,
  Database,
  FileText,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../api/endpoints';
import type {
  KnowledgeBaseItem,
  OpenVikingMemoryItem,
  ProfileItem,
  RecallHitItem,
} from '../types';

const props = defineProps<{
  initialTab?: 'kb' | 'memory';
  initialProfile?: string;
}>();

const emit = defineEmits<{
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const activeTab = ref<'kb' | 'memory'>(props.initialTab || 'kb');
const loading = ref(true);

const knowledgeBases = ref<KnowledgeBaseItem[]>([]);
const selectedKbId = ref<string>('');
const profiles = ref<ProfileItem[]>([]);
const selectedMemoryProfile = ref<string>(props.initialProfile || 'incident-triage');
const memories = ref<OpenVikingMemoryItem[]>([]);
const memoryVikingUri = ref('');
const loadingMemories = ref(false);

// Recall debugger & L1/L2 progressive drill-down
const recallQuery = ref('PowerShell 异常外联 处置手册');
const recallProfileFilter = ref<string>('incident-triage');
const recallHits = ref<RecallHitItem[]>([]);
const recalling = ref(false);
const drillLoading = ref(false);
const drillPreview = ref<{
  uri: string;
  layer: 'L1_overview' | 'L2_detail';
  title: string;
  body: string;
  source: string;
} | null>(null);

// Built-in baseline KB IDs (protected from deletion)
const SEED_KB_IDS = new Set([
  'kb-soc-runbooks',
  'kb-sec-products',
  'kb-biz-compliance',
]);

function isSeedKb(kbId: string): boolean {
  return SEED_KB_IDS.has(kbId);
}

// Paste Markdown Document Modal state (replaces file upload; .md only)
const showPasteMd = ref(false);
const savingMd = ref(false);
const mdForm = ref({ filename: '', content: '' });

const mdContentStats = computed(() => {
  const text = mdForm.value.content || '';
  const bytes = new Blob([text]).size;
  const lines = text ? text.split(/\r?\n/).length : 0;
  return {
    chars: text.length,
    lines,
    kb: Math.max(1, Math.ceil(bytes / 1024)),
  };
});

// Create / Delete KB Modal
const showCreateKb = ref(false);
const kbForm = ref({ name: '', description: '' });
const deletingKb = ref<KnowledgeBaseItem | null>(null);
const deletingKbBusy = ref(false);

const activeKb = computed(
  () =>
    knowledgeBases.value.find((k) => k.id === selectedKbId.value) ||
    knowledgeBases.value[0]
);

async function loadInitial() {
  loading.value = true;
  try {
    const [kRes, pRes] = await Promise.all([
      platformApi.listKnowledgeBases(),
      platformApi.listProfiles(),
    ]);
    knowledgeBases.value = kRes.items;
    profiles.value = pRes.items;
    if (knowledgeBases.value.length > 0 && !selectedKbId.value) {
      selectedKbId.value = knowledgeBases.value[0].id;
    }
    if (props.initialProfile) {
      selectedMemoryProfile.value = props.initialProfile;
    } else if (
      profiles.value.length > 0 &&
      !profiles.value.some((p) => p.name === selectedMemoryProfile.value)
    ) {
      selectedMemoryProfile.value = profiles.value[0].name;
    }
    await loadMemories();
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '加载知识库失败', 'warn');
  } finally {
    loading.value = false;
  }
}

async function loadMemories() {
  if (!selectedMemoryProfile.value) return;
  loadingMemories.value = true;
  try {
    const res = await platformApi.listProfileMemories(
      selectedMemoryProfile.value
    );
    memories.value = res.items;
    memoryVikingUri.value = res.viking_uri;
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '加载记忆失败', 'warn');
  } finally {
    loadingMemories.value = false;
  }
}

watch(
  () => props.initialTab,
  (val) => {
    if (val) activeTab.value = val;
  }
);

watch(
  () => props.initialProfile,
  (val) => {
    if (val) selectedMemoryProfile.value = val;
  }
);

watch(selectedMemoryProfile, () => {
  loadMemories();
});

async function handleCreateKb() {
  if (!kbForm.value.name.trim()) {
    emit('toast', '请填写知识库名称', 'warn');
    return;
  }
  try {
    const { knowledge_base } = await platformApi.createKnowledgeBase({
      name: kbForm.value.name.trim(),
      description: kbForm.value.description.trim(),
    });
    knowledgeBases.value = [knowledge_base, ...knowledgeBases.value];
    selectedKbId.value = knowledge_base.id;
    showCreateKb.value = false;
    kbForm.value = { name: '', description: '' };
    emit('toast', `已在 OpenViking 创建知识库「${knowledge_base.name}」`, 'success');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '建库失败', 'warn');
  }
}

function openDeleteKbModal(kb: KnowledgeBaseItem) {
  if (isSeedKb(kb.id)) {
    emit('toast', '默认内置知识库不允许删除', 'warn');
    return;
  }
  deletingKb.value = kb;
}

async function confirmDeleteKb() {
  if (!deletingKb.value) return;
  const target = deletingKb.value;
  deletingKbBusy.value = true;
  try {
    const res = await platformApi.deleteKnowledgeBase(target.id);
    knowledgeBases.value = knowledgeBases.value.filter((k) => k.id !== target.id);
    if (selectedKbId.value === target.id) {
      selectedKbId.value = knowledgeBases.value[0]?.id || '';
    }
    if (drillPreview.value?.uri.includes(`/${target.id}/`)) {
      drillPreview.value = null;
    }
    deletingKb.value = null;
    const unboundCount = res.unbound_profiles?.length || 0;
    emit(
      'toast',
      unboundCount > 0
        ? `已删除知识库「${target.name}」，并自动解除 ${unboundCount} 个智能体的绑定`
        : `已删除知识库「${target.name}」`,
      'warn'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '删除知识库失败', 'warn');
  } finally {
    deletingKbBusy.value = false;
  }
}

function openPasteMdModal() {
  mdForm.value = { filename: '', content: '' };
  showPasteMd.value = true;
}

async function handleCreateMdDoc() {
  if (!activeKb.value) return;
  const rawName = mdForm.value.filename.trim();
  const content = mdForm.value.content;
  if (!rawName) {
    emit('toast', '请填写 Markdown 文档名称', 'warn');
    return;
  }
  if (/[\\/]/.test(rawName) || rawName.includes('..')) {
    emit('toast', '文档名称不能包含路径分隔符或非法字符', 'warn');
    return;
  }
  const dotIdx = rawName.lastIndexOf('.');
  let finalName = rawName;
  if (dotIdx > 0) {
    const ext = rawName.slice(dotIdx).toLowerCase();
    if (ext !== '.md') {
      emit('toast', `现阶段仅支持 Markdown (.md) 文档，暂不支持 ${ext}`, 'warn');
      return;
    }
  } else {
    finalName = `${rawName}.md`;
  }
  if (!content.trim()) {
    emit('toast', '请粘贴 Markdown 正文内容', 'warn');
    return;
  }
  savingMd.value = true;
  try {
    const { document } = await platformApi.createKbMarkdownDocument(
      activeKb.value.id,
      { filename: finalName, content }
    );
    knowledgeBases.value = knowledgeBases.value.map((k) =>
      k.id === activeKb.value!.id
        ? { ...k, documents: [document, ...k.documents] }
        : k
    );
    showPasteMd.value = false;
    mdForm.value = { filename: '', content: '' };
    emit(
      'toast',
      `Markdown 文档「${document.filename}」已写入 OpenViking 并完成切片索引（${document.chunks} 片段）`,
      'success'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '保存文档失败', 'warn');
  } finally {
    savingMd.value = false;
  }
}

async function handleDeleteDoc(docId: string) {
  if (!activeKb.value) return;
  try {
    await platformApi.deleteKbDocument(activeKb.value.id, docId);
    knowledgeBases.value = knowledgeBases.value.map((k) =>
      k.id === activeKb.value!.id
        ? { ...k, documents: k.documents.filter((d) => d.id !== docId) }
        : k
    );
    emit('toast', '已从 OpenViking 删除该文档', 'warn');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '删除失败', 'warn');
  }
}

async function handleRecall() {
  if (!recallQuery.value.trim()) return;
  recalling.value = true;
  try {
    const res = await platformApi.recallKb({
      query: recallQuery.value.trim(),
      profile: recallProfileFilter.value || undefined,
    });
    recallHits.value = res.hits;
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '检索失败', 'warn');
  } finally {
    recalling.value = false;
  }
}

async function handleInspectLayer(
  uri: string,
  layer: 'L1' | 'L2',
  profile?: string
) {
  drillLoading.value = true;
  try {
    if (layer === 'L1') {
      const res = await platformApi.overviewKbDoc({ uri, profile });
      drillPreview.value = {
        uri: res.uri,
        layer: res.layer,
        title: `L1 概览 · ${res.filename}`,
        body: res.overview,
        source: res.source,
      };
    } else {
      const res = await platformApi.readKbDoc({ uri, profile });
      drillPreview.value = {
        uri: res.uri,
        layer: res.layer,
        title: `L2 原文 · ${res.filename}${res.truncated ? '（已截断）' : ''}`,
        body: res.content,
        source: res.source,
      };
    }
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '读取 L1/L2 内容失败', 'warn');
  } finally {
    drillLoading.value = false;
  }
}

async function handleDeleteMemory(memoryId: string) {
  try {
    await platformApi.deleteProfileMemory(
      selectedMemoryProfile.value,
      memoryId
    );
    memories.value = memories.value.filter((m) => m.id !== memoryId);
    emit('toast', '已清理该条 OpenViking 长期记忆', 'warn');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '清理失败', 'warn');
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
        <h1 class="text-[16px] font-semibold">
          知识库与长期记忆（OpenViking 独立服务）
        </h1>
        <p class="text-[12.5px] text-slate-500 dark:text-slate-400 mt-0.5">
          OpenViking 统一承载非结构化文档与 per-agent 长期记忆。
        </p>
      </div>
      <div class="flex items-center gap-2">
        <button
          v-if="activeTab === 'kb'"
          type="button"
          class="h-9 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] text-white text-[13px] font-medium inline-flex items-center gap-1.5"
          @click="showCreateKb = true"
        >
          <Plus class="w-4 h-4" />
          新建知识库
        </button>
      </div>
    </div>

    <!-- Tabs -->
    <div
      class="px-6 pt-2 bg-white dark:bg-[#161920] border-b border-slate-200 dark:border-[#2a2f3c] flex gap-5 text-[13px] shrink-0"
    >
      <button
        type="button"
        :class="[
          'pb-2.5 border-b-2 font-medium inline-flex items-center gap-1.5',
          activeTab === 'kb'
            ? 'border-[#1476ff] text-[#1476ff]'
            : 'border-transparent text-slate-500',
        ]"
        @click="activeTab = 'kb'"
      >
        <BookOpen class="w-4 h-4" />
        共享知识库（viking://resources/）
      </button>
      <button
        type="button"
        :class="[
          'pb-2.5 border-b-2 font-medium inline-flex items-center gap-1.5',
          activeTab === 'memory'
            ? 'border-[#1476ff] text-[#1476ff]'
            : 'border-transparent text-slate-500',
        ]"
        @click="activeTab = 'memory'"
      >
        <Database class="w-4 h-4" />
        Agent 长期记忆（viking://user/&lt;profile&gt;/memories/）
      </button>
    </div>

    <!-- Tab 1: Knowledge Base -->
    <div
      v-if="activeTab === 'kb'"
      class="flex-1 min-h-0 flex flex-col lg:flex-row overflow-hidden"
    >
      <!-- Left KB List -->
      <aside
        class="w-full lg:w-[290px] shrink-0 bg-white dark:bg-[#181b22] border-r border-slate-200 dark:border-[#2a2f3c] p-3 overflow-y-auto space-y-2"
      >
        <div
          v-for="kb in knowledgeBases"
          :key="kb.id"
          :class="[
            'p-3 rounded-lg border cursor-pointer transition-colors group',
            activeKb?.id === kb.id
              ? 'border-[#1476ff] bg-[#1476ff]/6'
              : 'border-slate-200 dark:border-[#2a2f3c] hover:bg-slate-50 dark:hover:bg-[#1f2430]',
          ]"
          @click="selectedKbId = kb.id"
        >
          <div class="flex items-start justify-between gap-2">
            <div class="font-medium text-[13.5px] truncate">{{ kb.name }}</div>
            <button
              v-if="!isSeedKb(kb.id)"
              type="button"
              title="删除知识库"
              class="p-1 -m-0.5 rounded text-slate-400 hover:text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/30 shrink-0"
              @click.stop="openDeleteKbModal(kb)"
            >
              <Trash2 class="w-3.5 h-3.5" />
            </button>
            <span
              v-else
              class="text-[11px] text-slate-400 shrink-0"
            >
              内置
            </span>
          </div>
          <div class="font-mono text-[11px] text-slate-400 truncate mt-0.5">
            {{ kb.viking_uri }}
          </div>
          <div class="text-[11.5px] text-slate-500 mt-1">
            {{ kb.documents.length }} 篇文档 · {{ kb.status === 'ready' ? '已就绪' : '索引中' }}
          </div>
        </div>
      </aside>

      <!-- Right Docs & Recall Tester -->
      <div class="flex-1 min-w-0 overflow-y-auto p-6 space-y-6">
        <div
          v-if="activeKb"
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4"
        >
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <h2 class="text-[15px] font-semibold truncate">{{ activeKb.name }}</h2>
                <span
                  v-if="isSeedKb(activeKb.id)"
                  class="text-[11px] text-slate-400 shrink-0"
                >
                  内置默认库
                </span>
              </div>
              <p class="text-[12px] text-slate-500 mt-0.5">
                {{ activeKb.description }} · <code>{{ activeKb.viking_uri }}</code>
              </p>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              <button
                v-if="!isSeedKb(activeKb.id)"
                type="button"
                class="h-8 px-3 rounded-md border border-rose-200 dark:border-rose-900/50 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 text-[12.5px] inline-flex items-center gap-1.5"
                @click="openDeleteKbModal(activeKb)"
              >
                <Trash2 class="w-3.5 h-3.5" />
                删除知识库
              </button>
              <button
                type="button"
                class="h-8 px-3.5 rounded-md bg-[#1476ff] hover:bg-[#0f64de] text-white text-[12.5px] font-medium inline-flex items-center gap-1.5"
                @click="openPasteMdModal"
              >
                <ClipboardPaste class="w-3.5 h-3.5" />
                粘贴新增 MD 文档
              </button>
            </div>
          </div>

          <div
            v-if="activeKb.documents.length === 0"
            class="py-8 text-center text-[12.5px] text-slate-400"
          >
            暂无文档，点击右上角「粘贴新增 MD 文档」直接复制粘贴 Markdown 内容录入。
          </div>

          <div v-else class="divide-y divide-slate-100 dark:divide-[#252a36]">
            <div
              v-for="doc in activeKb.documents"
              :key="doc.id"
              class="py-3 flex items-center justify-between gap-3 text-[13px]"
            >
              <div class="flex items-center gap-2.5 min-w-0">
                <FileText class="w-4 h-4 text-[#1476ff] shrink-0" />
                <div class="min-w-0">
                  <div class="font-medium truncate">{{ doc.filename }}</div>
                  <div class="text-[11.5px] text-slate-400">
                    {{ doc.size_kb }} KB · {{ doc.chunks }} 个切分片段 · 更新于 {{ doc.updated_at }}
                  </div>
                </div>
              </div>
              <div class="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  :disabled="drillLoading"
                  class="px-2 py-0.5 rounded border border-slate-200 dark:border-[#323846] text-[11px] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#232836]"
                  @click="
                    handleInspectLayer(
                      doc.viking_uri || `viking://resources/${activeKb.id}/${doc.filename}`,
                      'L1'
                    )
                  "
                >
                  L1 概览
                </button>
                <button
                  type="button"
                  :disabled="drillLoading"
                  class="px-2 py-0.5 rounded border border-slate-200 dark:border-[#323846] text-[11px] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#232836]"
                  @click="
                    handleInspectLayer(
                      doc.viking_uri || `viking://resources/${activeKb.id}/${doc.filename}`,
                      'L2'
                    )
                  "
                >
                  L2 原文
                </button>
                <span class="px-2 py-0.5 rounded text-[11px] bg-emerald-50 text-emerald-700 dark:bg-emerald-950/40 dark:text-emerald-300">
                  {{ doc.status === 'indexed' ? '已索引' : '解析中' }}
                </span>
                <button
                  type="button"
                  class="p-1.5 text-slate-400 hover:text-rose-500"
                  @click="handleDeleteDoc(doc.id)"
                >
                  <Trash2 class="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>
        </div>

        <!-- Recall Debugger -->
        <div
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-3"
        >
          <div class="font-semibold text-[14px]">OpenViking 检索召回测试</div>
          <div class="flex flex-wrap gap-2">
            <select
              v-model="recallProfileFilter"
              class="h-9 px-2.5 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] text-[12.5px]"
            >
              <option value="">不限定 Profile（全库检索）</option>
              <option v-for="p in profiles" :key="p.name" :value="p.name">
                限定 {{ p.display_name }} 绑定目录
              </option>
            </select>
            <input
              v-model="recallQuery"
              type="text"
              placeholder="输入安全问题测试命中片段与相似度..."
              class="flex-1 min-w-[200px] h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] text-[13px]"
              @keyup.enter="handleRecall"
            />
            <button
              type="button"
              :disabled="recalling"
              class="h-9 px-4 rounded-md bg-[#1476ff] text-white text-[13px] font-medium inline-flex items-center gap-1.5"
              @click="handleRecall"
            >
              <Search class="w-3.5 h-3.5" />
              {{ recalling ? '检索中...' : '测试召回' }}
            </button>
          </div>

          <div v-if="recallHits.length > 0" class="space-y-2 pt-2">
            <div
              v-for="(hit, idx) in recallHits"
              :key="idx"
              class="p-3 rounded-lg bg-slate-50 dark:bg-[#14171d] border border-slate-200 dark:border-[#2a2f3c] text-[12.5px] space-y-1.5"
            >
              <div class="flex items-center justify-between gap-2 flex-wrap">
                <span class="font-medium text-slate-800 dark:text-slate-100">
                  {{ hit.kb_name }} / {{ hit.filename }}
                </span>
                <div class="flex items-center gap-1.5">
                  <button
                    type="button"
                    :disabled="drillLoading"
                    class="px-2 py-0.5 rounded border border-slate-200 dark:border-[#323846] text-[11px] hover:bg-white dark:hover:bg-[#1e232e]"
                    @click="handleInspectLayer(hit.viking_uri, 'L1', recallProfileFilter || undefined)"
                  >
                    L1 概览
                  </button>
                  <button
                    type="button"
                    :disabled="drillLoading"
                    class="px-2 py-0.5 rounded border border-slate-200 dark:border-[#323846] text-[11px] hover:bg-white dark:hover:bg-[#1e232e]"
                    @click="handleInspectLayer(hit.viking_uri, 'L2', recallProfileFilter || undefined)"
                  >
                    L2 原文
                  </button>
                  <span class="px-1.5 py-0.5 rounded bg-emerald-100 text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300 font-mono text-[11px]">
                    score {{ hit.score }}
                  </span>
                </div>
              </div>
              <div class="font-mono text-[11px] text-slate-400">{{ hit.viking_uri }}</div>
              <p class="text-slate-600 dark:text-slate-300">{{ hit.snippet }}</p>
            </div>
          </div>

          <!-- Progressive L1 / L2 Preview -->
          <div
            v-if="drillPreview"
            class="mt-3 rounded-lg border border-[#1476ff]/40 bg-[#1476ff]/4 dark:bg-[#14171d] p-4 space-y-2"
          >
            <div class="flex items-center justify-between gap-2">
              <div>
                <div class="text-[13px] font-semibold text-slate-800 dark:text-slate-100">
                  {{ drillPreview.title }}
                </div>
                <div class="font-mono text-[11px] text-slate-400">
                  {{ drillPreview.uri }} · {{ drillPreview.source }}
                </div>
              </div>
              <button
                type="button"
                class="p-1 text-slate-400 hover:text-slate-600"
                @click="drillPreview = null"
              >
                <X class="w-4 h-4" />
              </button>
            </div>
            <pre
              class="text-[12px] leading-5 whitespace-pre-wrap break-words font-mono bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] rounded p-3 max-h-64 overflow-y-auto text-slate-700 dark:text-slate-200"
            >{{ drillPreview.body }}</pre>
          </div>
        </div>
      </div>
    </div>

    <!-- Tab 2: OpenViking Per-Agent Memories -->
    <div v-else class="flex-1 overflow-y-auto p-6">
      <div class="max-w-5xl mx-auto space-y-4">
        <div
          class="p-3.5 rounded-lg bg-blue-50/80 dark:bg-blue-950/30 border border-blue-200/70 dark:border-blue-800/40 text-[12.5px] text-blue-800 dark:text-blue-200"
        >
          <strong>岗位共享记忆语义（v1.2 §7.2）</strong>：OpenViking 全局单 Account，<code>user = profile 名</code>，不做分析师个人层记忆。同一 Agent 跨分析师共享沉淀经验；请定期巡检清理可能造成跨事件污染的个案条目。
        </div>

        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <span class="text-[13px] font-medium">选择 Agent（Profile）：</span>
            <select
              v-model="selectedMemoryProfile"
              class="h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#181b22] text-[13px]"
            >
              <option v-for="p in profiles" :key="p.name" :value="p.name">
                {{ p.display_name }} ({{ p.name }})
              </option>
            </select>
            <span class="font-mono text-[12px] text-slate-400">
              {{ memoryVikingUri }}
            </span>
          </div>
          <button
            type="button"
            class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12px] inline-flex items-center gap-1"
            @click="loadMemories"
          >
            <RefreshCw class="w-3.5 h-3.5" />
            刷新记忆
          </button>
        </div>

        <div v-if="loadingMemories" class="py-12 text-center text-[13px] text-slate-400">
          正在从 OpenViking 读取长期记忆...
        </div>

        <div
          v-else-if="memories.length === 0"
          class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-10 text-center text-[13px] text-slate-400"
        >
          该 Agent 暂未沉淀长期记忆条目。
        </div>

        <div v-else class="space-y-3">
          <div
            v-for="m in memories"
            :key="m.id"
            class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4 flex items-start justify-between gap-4"
          >
            <div class="space-y-1.5 min-w-0 flex-1">
              <div class="flex items-center gap-2 flex-wrap">
                <span class="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 dark:bg-indigo-950/40 dark:text-indigo-300 text-[11px] font-medium">
                  {{ m.category }}
                </span>
                <span class="font-mono text-[11px] text-slate-400">{{ m.viking_uri }}</span>
                <span class="text-[11px] text-slate-400">
                  来源会话：{{ m.source_conversation_id }} · {{ m.committed_at }}
                </span>
              </div>
              <p class="text-[13px] text-slate-700 dark:text-slate-200 leading-5">
                {{ m.summary }}
              </p>
            </div>

            <button
              type="button"
              class="h-8 px-2.5 rounded border border-rose-200 dark:border-rose-900/50 text-rose-600 text-[12px] hover:bg-rose-50 dark:hover:bg-rose-950/30 inline-flex items-center gap-1 shrink-0"
              @click="handleDeleteMemory(m.id)"
            >
              <Trash2 class="w-3.5 h-3.5" />
              清理
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Create KB Modal -->
    <div
      v-if="showCreateKb"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      @click.self="showCreateKb = false"
    >
      <div
        class="w-full max-w-md rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4 shadow-2xl text-[13px]"
      >
        <div class="flex items-center justify-between">
          <h3 class="text-[15px] font-semibold">新建 OpenViking 共享知识库</h3>
          <button type="button" @click="showCreateKb = false">
            <X class="w-4 h-4" />
          </button>
        </div>
        <div>
          <label class="block text-[12px] font-medium mb-1">知识库名称 *</label>
          <input
            v-model="kbForm.name"
            type="text"
            placeholder="如 应急响应演练复盘库"
            class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
          />
        </div>
        <div>
          <label class="block text-[12px] font-medium mb-1">简介</label>
          <textarea
            v-model="kbForm.description"
            rows="3"
            class="w-full p-2.5 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
          />
        </div>
        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d]"
            @click="showCreateKb = false"
          >
            取消
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-[#1476ff] text-white font-medium"
            @click="handleCreateKb"
          >
            创建
          </button>
        </div>
      </div>
    </div>

    <!-- Paste Markdown Document Modal (.md only) -->
    <div
      v-if="showPasteMd && activeKb"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      @click.self="showPasteMd = false"
    >
      <div
        class="w-full max-w-3xl rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4 shadow-2xl text-[13px]"
      >
        <div class="flex items-start justify-between gap-3">
          <div>
            <h3 class="text-[15px] font-semibold">粘贴新增 Markdown 文档</h3>
            <p class="text-[12px] text-slate-500 dark:text-slate-400 mt-0.5">
              目标知识库：{{ activeKb.name }} · 现阶段仅支持 <span class="font-mono">.md</span>（Markdown）格式，直接复制粘贴正文即可自动切片索引。
            </p>
          </div>
          <button type="button" @click="showPasteMd = false">
            <X class="w-4 h-4 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200" />
          </button>
        </div>

        <div>
          <label class="block text-[12px] font-medium mb-1">
            文档名称（仅支持 .md） *
          </label>
          <input
            v-model="mdForm.filename"
            type="text"
            placeholder="例如：waf-emergency-runbook.md（省略后缀将自动补全 .md）"
            class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] font-mono text-[12.5px] focus:outline-none focus:border-[#1476ff]"
          />
        </div>

        <div>
          <div class="flex items-center justify-between mb-1">
            <label class="text-[12px] font-medium">Markdown 正文 *</label>
            <span class="text-[11.5px] font-mono tabular-nums text-slate-400">
              {{ mdContentStats.lines }} 行 · {{ mdContentStats.chars }} 字符 · 约 {{ mdContentStats.kb }} KB
            </span>
          </div>
          <textarea
            v-model="mdForm.content"
            rows="14"
            spellcheck="false"
            placeholder="# 告警研判与处置手册&#10;&#10;## 1. 研判要点&#10;- 直接复制粘贴 Markdown 文档内容到此处&#10;- 提交后将自动写入 OpenViking 并建立 L0/L1/L2 分层索引"
            class="w-full p-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-slate-50 dark:bg-[#12151c] font-mono text-[12.5px] leading-relaxed focus:outline-none focus:border-[#1476ff]"
          />
        </div>

        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d]"
            @click="showPasteMd = false"
          >
            取消
          </button>
          <button
            type="button"
            :disabled="savingMd"
            class="h-9 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] disabled:opacity-50 text-white font-medium"
            @click="handleCreateMdDoc"
          >
            {{ savingMd ? '保存并索引中...' : '保存 Markdown 文档' }}
          </button>
        </div>
      </div>
    </div>

    <!-- Delete KB Confirmation Modal -->
    <div
      v-if="deletingKb"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      @click.self="deletingKb = null"
    >
      <div
        class="w-full max-w-md rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4 shadow-2xl text-[13px]"
      >
        <div class="flex items-center justify-between">
          <h3 class="text-[15px] font-semibold text-rose-600 dark:text-rose-400">
            确认删除知识库
          </h3>
          <button type="button" @click="deletingKb = null">
            <X class="w-4 h-4 text-slate-400" />
          </button>
        </div>
        <p class="text-slate-700 dark:text-slate-200 leading-relaxed">
          即将删除共享知识库 <strong>{{ deletingKb.name }}</strong>（包含 {{ deletingKb.documents.length }} 篇文档，URI：<code class="text-[12px]">{{ deletingKb.viking_uri }}</code>）。删除后将同时清理 OpenViking 对应目录，并自动解除关联智能体的绑定，此操作不可撤销。
        </p>
        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d]"
            @click="deletingKb = null"
          >
            取消
          </button>
          <button
            type="button"
            :disabled="deletingKbBusy"
            class="h-9 px-4 rounded-md bg-rose-600 hover:bg-rose-700 disabled:opacity-50 text-white font-medium"
            @click="confirmDeleteKb"
          >
            {{ deletingKbBusy ? '删除中...' : '确认删除' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
