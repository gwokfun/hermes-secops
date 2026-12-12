<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import {
  LayoutGrid,
  List,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Trash2,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../api/endpoints';
import type { MachineSkillItem, ProfileItem, SharedSkillItem } from '../types';

const emit = defineEmits<{
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const loading = ref(true);
const viewMode = ref<'list' | 'card'>('list');
const sourceFilter = ref<'all' | 'shared' | 'machine'>('all');
const search = ref('');

const sharedSkills = ref<SharedSkillItem[]>([]);
const machineSkills = ref<MachineSkillItem[]>([]);
const profiles = ref<ProfileItem[]>([]);

type UnifiedSkill =
  | ({ kind: 'shared' } & SharedSkillItem)
  | ({ kind: 'machine' } & MachineSkillItem);

const selectedSkill = ref<UnifiedSkill | null>(null);
const editContent = ref('');
const editTitle = ref('');
const editCategory = ref('');
const editDesc = ref('');
const saving = ref(false);

const showCreateModal = ref(false);
const createForm = ref({
  name: '',
  title: '',
  category: '事件研判',
  description: '',
  content:
    '---\nname: new-secops-skill\ndescription: 仅使用标准 frontmatter 字段（OpenViking 保真要求）\nallowed-tools: [siem_query, openviking_search]\ntags: [soc]\n---\n\n# 技能步骤\n\n1. 只读查询相关日志与知识库。\n2. 输出研判结论。\n',
});

const unifiedList = computed<UnifiedSkill[]>(() => {
  const q = search.value.trim().toLowerCase();
  const list: UnifiedSkill[] = [
    ...sharedSkills.value.map((s) => ({ kind: 'shared' as const, ...s })),
    ...machineSkills.value.map((m) => ({ kind: 'machine' as const, ...m })),
  ];
  return list.filter((item) => {
    if (sourceFilter.value !== 'all' && item.kind !== sourceFilter.value) {
      return false;
    }
    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      item.name.toLowerCase().includes(q) ||
      item.description.toLowerCase().includes(q) ||
      item.category.toLowerCase().includes(q)
    );
  });
});

const groupedSkills = computed(() => {
  const map = new Map<string, UnifiedSkill[]>();
  for (const item of unifiedList.value) {
    const arr = map.get(item.category) || [];
    arr.push(item);
    map.set(item.category, arr);
  }
  return Array.from(map.entries()).map(([category, items]) => ({
    category,
    items,
  }));
});

const boundProfilesForSelected = computed(() => {
  if (!selectedSkill.value || selectedSkill.value.kind !== 'shared') return [];
  const skillName = selectedSkill.value.name;
  return profiles.value.filter((p) => p.shared_skills.includes(skillName));
});

async function loadData() {
  loading.value = true;
  try {
    const [sRes, mRes, pRes] = await Promise.all([
      platformApi.listSharedSkills(),
      platformApi.listMachineSkills(),
      platformApi.listProfiles(),
    ]);
    sharedSkills.value = sRes.items;
    machineSkills.value = mRes.items;
    profiles.value = pRes.items;
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '加载技能库失败', 'warn');
  } finally {
    loading.value = false;
  }
}

function openSkillDetail(item: UnifiedSkill) {
  selectedSkill.value = item;
  editTitle.value = item.title;
  editCategory.value = item.category;
  editDesc.value = item.description;
  editContent.value = item.content;
}

async function handleSaveShared() {
  if (!selectedSkill.value || selectedSkill.value.kind !== 'shared') return;
  saving.value = true;
  try {
    const res = await platformApi.updateSharedSkill(
      selectedSkill.value.name,
      {
        title: editTitle.value,
        category: editCategory.value,
        description: editDesc.value,
        allowed_tools: selectedSkill.value.allowed_tools,
        tags: selectedSkill.value.tags,
        content: editContent.value,
      }
    );
    const { skill } = res;
    sharedSkills.value = sharedSkills.value.map((s) =>
      s.name === skill.name ? skill : s
    );
    selectedSkill.value = { kind: 'shared', ...skill };
    if (res.openviking_synced === false) {
      emit('toast', res.warning || `共享技能「${skill.title}」已保存本地，但远端 OpenViking 同步失败`, 'warn');
    } else {
      emit('toast', `共享技能「${skill.title}」已保存到 OpenViking`, 'success');
    }
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '保存失败', 'warn');
  } finally {
    saving.value = false;
  }
}

async function handleCreateShared() {
  const slug = createForm.value.name.trim().toLowerCase();
  const title = createForm.value.title.trim();
  if (!slug || !title) {
    emit('toast', '请填写技能标识与标题', 'warn');
    return;
  }
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(slug)) {
    emit('toast', '技能标识仅允许小写字母、数字与连字符（如 phishing-check）', 'warn');
    return;
  }
  try {
    const res = await platformApi.createSharedSkill(
      slug,
      {
        title,
        category: createForm.value.category,
        description: createForm.value.description,
        allowed_tools: [],
        tags: ['soc'],
        content: createForm.value.content,
      }
    );
    const { skill } = res;
    sharedSkills.value = [skill, ...sharedSkills.value];
    showCreateModal.value = false;
    createForm.value.name = '';
    createForm.value.title = '';
    createForm.value.description = '';
    if (res.openviking_synced === false) {
      emit('toast', res.warning || `共享技能「${skill.title}」已创建本地，但远端 OpenViking 同步失败`, 'warn');
    } else {
      emit('toast', `已在 OpenViking 新建共享技能「${skill.title}」`, 'success');
    }
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '创建失败', 'warn');
  }
}

async function handleDeleteShared(name: string) {
  try {
    const res = await platformApi.deleteSharedSkill(name);
    sharedSkills.value = sharedSkills.value.filter((s) => s.name !== name);
    selectedSkill.value = null;
    if (res.openviking_synced === false) {
      emit('toast', res.warning || `已从本地删除 [${name}]，但远端 OpenViking 删除失败`, 'warn');
    } else {
      emit('toast', `已删除共享技能 [${name}]`, 'warn');
    }
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '删除失败', 'warn');
  }
}

async function handleSyncToProfile(profileName: string) {
  try {
    const res = await platformApi.syncProfileSkills(profileName);
    profiles.value = profiles.value.map((p) =>
      p.name === res.profile.name ? res.profile : p
    );
    emit(
      'toast',
      `已镜像同步至 Profile [${profileName}]（快照 ${res.snapshot_id}）`,
      'success'
    );
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '同步失败', 'warn');
  }
}

onMounted(() => {
  loadData();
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
          技能库（OpenViking 共享技能 + 平台内置）
        </h1>
        <p class="text-[12.5px] text-slate-500 dark:text-slate-400 mt-0.5">
          共享技能存于 OpenViking <code>viking://agent/skills/</code>（在线读写，同步即覆盖 Profile 本地修改）；内置技能随 平台 发布（只读）。点击条目查看详情。
        </p>
      </div>
      <div class="flex items-center gap-2">
        <button
          type="button"
          class="h-9 px-3 rounded-md border border-slate-200 dark:border-[#323846] text-[12.5px] inline-flex items-center gap-1"
          @click="loadData"
        >
          <RefreshCw class="w-3.5 h-3.5" />
          刷新
        </button>
        <button
          type="button"
          class="h-9 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] text-white text-[13px] font-medium inline-flex items-center gap-1.5"
          @click="showCreateModal = true"
        >
          <Plus class="w-4 h-4" />
          新建共享技能
        </button>
      </div>
    </div>

    <!-- Toolbar -->
    <div
      class="px-6 py-3 bg-white/80 dark:bg-[#161920] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3 shrink-0"
    >
      <div class="flex items-center gap-2">
        <div class="relative w-64">
          <Search
            class="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2"
          />
          <input
            v-model="search"
            type="text"
            placeholder="搜索技能名称、分类或描述..."
            class="w-full h-8 pl-8 pr-3 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#14171d] text-[12.5px]"
          />
        </div>
        <div class="flex rounded-md border border-slate-200 dark:border-[#323846] overflow-hidden text-[12px]">
          <button
            v-for="opt in [
              { id: 'all', label: '全部' },
              { id: 'shared', label: 'OpenViking 共享' },
              { id: 'machine', label: '内置只读' },
            ] as const"
            :key="opt.id"
            type="button"
            :class="[
              'px-2.5 py-1.5 transition-colors',
              sourceFilter === opt.id
                ? 'bg-[#1476ff] text-white font-medium'
                : 'bg-white dark:bg-[#181b22] text-slate-600 dark:text-slate-300',
            ]"
            @click="sourceFilter = opt.id"
          >
            {{ opt.label }}
          </button>
        </div>
      </div>

      <div class="flex rounded-md border border-slate-200 dark:border-[#323846] overflow-hidden">
        <button
          type="button"
          :class="[
            'p-1.5',
            viewMode === 'list'
              ? 'bg-[#1476ff]/12 text-[#1476ff]'
              : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-[#232836]',
          ]"
          title="列表视图"
          @click="viewMode = 'list'"
        >
          <List class="w-4 h-4" />
        </button>
        <button
          type="button"
          :class="[
            'p-1.5',
            viewMode === 'card'
              ? 'bg-[#1476ff]/12 text-[#1476ff]'
              : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-[#232836]',
          ]"
          title="卡片视图"
          @click="viewMode = 'card'"
        >
          <LayoutGrid class="w-4 h-4" />
        </button>
      </div>
    </div>

    <!-- Grouped Content -->
    <div class="flex-1 overflow-y-auto p-6">
      <div v-if="loading" class="py-12 text-center text-[13px] text-slate-400">
        正在加载 OpenViking 共享技能与机器级技能...
      </div>

      <div v-else class="max-w-7xl mx-auto space-y-6">
        <div v-for="group in groupedSkills" :key="group.category" class="space-y-2.5">
          <div class="flex items-center gap-2 text-[13px] font-semibold text-slate-700 dark:text-slate-200">
            <span>{{ group.category }}</span>
            <span class="text-[11.5px] font-normal text-slate-400">({{ group.items.length }})</span>
          </div>

          <!-- Default List View -->
          <div
            v-if="viewMode === 'list'"
            class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#252a36] overflow-hidden"
          >
            <div
              v-for="item in group.items"
              :key="item.kind + item.name"
              class="px-4 py-3 hover:bg-slate-50 dark:hover:bg-[#1e232e] cursor-pointer flex items-center justify-between gap-4"
              @click="openSkillDetail(item)"
            >
              <div class="min-w-0 flex-1">
                <div class="flex items-center gap-2">
                  <span class="font-medium text-[13.5px]">{{ item.title }}</span>
                  <span class="font-mono text-[11.5px] text-slate-400">{{ item.name }}</span>
                  <span
                    v-if="item.kind === 'shared'"
                    class="px-1.5 py-0.5 rounded text-[10.5px] bg-blue-50 text-[#1476ff] dark:bg-blue-950/40"
                  >
                    OpenViking 共享 · 可编辑
                  </span>
                  <span
                    v-else
                    class="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-[10.5px] bg-slate-100 text-slate-600 dark:bg-[#232836] dark:text-slate-300"
                  >
                    <Lock class="w-2.5 h-2.5" />内置只读
                  </span>
                </div>
                <p class="text-[12px] text-slate-500 mt-0.5 truncate">{{ item.description }}</p>
              </div>
              <span class="text-[12px] text-[#1476ff] shrink-0">查看内容 →</span>
            </div>
          </div>

          <!-- Card View -->
          <div v-else class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
            <div
              v-for="item in group.items"
              :key="item.kind + item.name"
              class="rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-4 hover:border-[#1476ff]/60 cursor-pointer flex flex-col gap-2"
              @click="openSkillDetail(item)"
            >
              <div class="flex items-center justify-between gap-2">
                <span class="font-medium text-[13.5px] truncate">{{ item.title }}</span>
                <span
                  :class="[
                    'px-1.5 py-0.5 rounded text-[10.5px] shrink-0',
                    item.kind === 'shared'
                      ? 'bg-blue-50 text-[#1476ff] dark:bg-blue-950/40'
                      : 'bg-slate-100 text-slate-600 dark:bg-[#232836] dark:text-slate-300',
                  ]"
                >
                  {{ item.kind === 'shared' ? 'OpenViking' : '内置只读' }}
                </span>
              </div>
              <div class="font-mono text-[11px] text-slate-400">{{ item.name }}</div>
              <p class="text-[12px] text-slate-500 line-clamp-2">{{ item.description }}</p>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Detail Drawer (opens only on click) -->
    <div
      v-if="selectedSkill"
      class="fixed inset-0 z-40 bg-slate-900/45 flex justify-end"
      @click.self="selectedSkill = null"
    >
      <div
        class="w-full max-w-2xl bg-white dark:bg-[#181b22] h-full flex flex-col border-l border-slate-200 dark:border-[#2a2f3c] shadow-2xl"
      >
        <div
          class="px-5 py-4 border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between"
        >
          <div>
            <h2 class="text-[15px] font-semibold">{{ selectedSkill.title }}</h2>
            <p class="text-[12px] font-mono text-slate-400">
              {{
                selectedSkill.kind === 'shared'
                  ? selectedSkill.viking_uri
                  : `secops builtin: ${selectedSkill.name}`
              }}
            </p>
          </div>
          <button
            type="button"
            class="w-8 h-8 rounded hover:bg-slate-100 dark:hover:bg-[#232836] flex items-center justify-center"
            @click="selectedSkill = null"
          >
            <X class="w-4 h-4" />
          </button>
        </div>

        <div class="flex-1 overflow-y-auto p-5 space-y-4 text-[13px]">
          <div
            v-if="selectedSkill.kind === 'shared'"
            class="p-3 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200/70 dark:border-amber-800/40 text-[12px] text-amber-800 dark:text-amber-200"
          >
            <strong>覆盖纪律</strong>：共享技能以 OpenViking 为准，仅使用标准 frontmatter 字段（name / description / allowed-tools / tags）；同步至 Profile 时会直接覆盖本地修改并自动打 Git 快照。
          </div>

          <div
            v-if="selectedSkill.kind === 'shared' && boundProfilesForSelected.length > 0"
            class="flex flex-wrap items-center gap-2 text-[12px]"
          >
            <span class="text-slate-500">已勾选此技能的 Profile：</span>
            <button
              v-for="bp in boundProfilesForSelected"
              :key="bp.name"
              type="button"
              class="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#1476ff]/10 text-[#1476ff] hover:bg-[#1476ff]/20"
              @click="handleSyncToProfile(bp.name)"
            >
              <Sparkles class="w-3 h-3" />
              镜像同步到 {{ bp.display_name }}
            </button>
          </div>

          <template v-if="selectedSkill.kind === 'shared'">
            <div class="grid grid-cols-2 gap-3">
              <div>
                <label class="block text-[12px] font-medium mb-1">标题</label>
                <input
                  v-model="editTitle"
                  type="text"
                  class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
                />
              </div>
              <div>
                <label class="block text-[12px] font-medium mb-1">分类</label>
                <input
                  v-model="editCategory"
                  type="text"
                  class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
                />
              </div>
            </div>
            <div>
              <label class="block text-[12px] font-medium mb-1">简介</label>
              <input
                v-model="editDesc"
                type="text"
                class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
              />
            </div>
            <div>
              <label class="block text-[12px] font-medium mb-1">SKILL.md 内容（可读写）</label>
              <textarea
                v-model="editContent"
                rows="14"
                class="w-full p-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] font-mono text-[12px]"
              />
            </div>
          </template>

          <template v-else>
            <div class="text-[12.5px] text-slate-600 dark:text-slate-300">
              {{ selectedSkill.description }}
            </div>
            <pre
              class="p-4 rounded-lg bg-slate-50 dark:bg-[#13161e] border border-slate-200 dark:border-[#2a2f3c] font-mono text-[12px] whitespace-pre-wrap"
            >{{ selectedSkill.content }}</pre>
          </template>
        </div>

        <div
          class="px-5 py-3.5 border-t border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between"
        >
          <button
            v-if="selectedSkill.kind === 'shared'"
            type="button"
            class="h-9 px-3 rounded-md text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/30 text-[12.5px] inline-flex items-center gap-1"
            @click="handleDeleteShared(selectedSkill.name)"
          >
            <Trash2 class="w-3.5 h-3.5" />
            删除技能
          </button>
          <span v-else class="text-[12px] text-slate-400">内置只读技能不可编辑</span>

          <div class="flex gap-2">
            <button
              type="button"
              class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d] text-[13px]"
              @click="selectedSkill = null"
            >
              关闭
            </button>
            <button
              v-if="selectedSkill.kind === 'shared'"
              type="button"
              :disabled="saving"
              class="h-9 px-4 rounded-md bg-[#1476ff] text-white text-[13px] font-medium disabled:opacity-60"
              @click="handleSaveShared"
            >
              {{ saving ? '保存中...' : '保存至 OpenViking' }}
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Create Shared Skill Modal -->
    <div
      v-if="showCreateModal"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      @click.self="showCreateModal = false"
    >
      <div
        class="w-full max-w-xl rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] p-5 space-y-4 shadow-2xl text-[13px]"
      >
        <div class="flex items-center justify-between">
          <h3 class="text-[15px] font-semibold">新建 OpenViking 共享技能</h3>
          <button type="button" @click="showCreateModal = false">
            <X class="w-4 h-4" />
          </button>
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-[12px] font-medium mb-1">技能标识（英文目录名）*</label>
            <input
              v-model="createForm.name"
              type="text"
              placeholder="如 ransomware-triage"
              class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] font-mono text-[12px]"
            />
          </div>
          <div>
            <label class="block text-[12px] font-medium mb-1">显示标题 *</label>
            <input
              v-model="createForm.title"
              type="text"
              placeholder="如 勒索告警快速排查"
              class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
            />
          </div>
        </div>

        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-[12px] font-medium mb-1">分类</label>
            <input
              v-model="createForm.category"
              type="text"
              class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
            />
          </div>
          <div>
            <label class="block text-[12px] font-medium mb-1">简介</label>
            <input
              v-model="createForm.description"
              type="text"
              class="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d]"
            />
          </div>
        </div>

        <div>
          <label class="block text-[12px] font-medium mb-1">SKILL.md 内容</label>
          <textarea
            v-model="createForm.content"
            rows="9"
            class="w-full p-2.5 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#14171d] font-mono text-[12px]"
          />
        </div>

        <div class="flex justify-end gap-2">
          <button
            type="button"
            class="h-9 px-4 rounded-md border border-slate-300 dark:border-[#343b4d]"
            @click="showCreateModal = false"
          >
            取消
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-[#1476ff] text-white font-medium"
            @click="handleCreateShared"
          >
            保存至 OpenViking
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
