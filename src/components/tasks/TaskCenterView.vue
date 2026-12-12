<script setup lang="ts">
import { ref, watch } from 'vue';
import { CalendarClock, Network, Terminal } from 'lucide-vue-next';
import type { PendingSwarmLaunch, TaskSubTab } from '../../types';
import SingleTaskView from './SingleTaskView.vue';
import SwarmCenterView from '../swarms/SwarmCenterView.vue';
import ScheduledTaskView from './ScheduledTaskView.vue';

const props = defineProps<{
  initialTab?: TaskSubTab;
  pendingSwarmLaunch?: PendingSwarmLaunch | null;
}>();

const emit = defineEmits<{
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
  (e: 'consumed-swarm-launch'): void;
  (e: 'open-playbook-run', runId: string): void;
}>();

const activeTab = ref<TaskSubTab>(props.initialTab || 'single');
const focusSingleTaskId = ref<string | null>(null);
const localSwarmLaunch = ref<PendingSwarmLaunch | null>(null);

watch(
  () => props.initialTab,
  (val) => {
    if (val) activeTab.value = val;
  }
);

watch(
  () => props.pendingSwarmLaunch,
  (val) => {
    if (!val) return;
    activeTab.value = 'swarm';
    localSwarmLaunch.value = val;
  },
  { immediate: true }
);

const subTabs: Array<{ id: TaskSubTab; label: string; icon: typeof Terminal }> = [
  { id: 'single', label: '单次任务', icon: Terminal },
  { id: 'swarm', label: '协作任务', icon: Network },
  { id: 'schedule', label: '定时任务', icon: CalendarClock },
];

function handleOpenTargetFromSchedule(targetType: 'single' | 'swarm' | 'playbook', targetId: string) {
  if (targetType === 'single') {
    focusSingleTaskId.value = targetId;
    activeTab.value = 'single';
  } else if (targetType === 'playbook') {
    emit('open-playbook-run', targetId);
  } else {
    localSwarmLaunch.value = { action: 'detail', swarmId: targetId };
    activeTab.value = 'swarm';
  }
}
</script>

<template>
  <div class="flex-1 min-w-0 min-h-0 flex flex-col bg-[#f5f7fb] dark:bg-[#111318]">
    <!-- Top Segmented Sub-Tab Strip -->
    <div
      class="h-11 shrink-0 px-6 bg-white dark:bg-[#181b22] border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-4"
    >
      <div class="flex items-center gap-1 p-0.5 rounded-md bg-slate-100 dark:bg-[#20242e]">
        <button
          v-for="tab in subTabs"
          :key="tab.id"
          type="button"
          :class="[
            'h-7 px-3.5 rounded text-[12.5px] font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0',
            activeTab === tab.id
              ? 'bg-white dark:bg-[#181b22] text-[#1476ff] dark:text-[#6ea8ff] shadow-xs'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100',
          ]"
          @click="activeTab = tab.id"
        >
          <component :is="tab.icon" class="w-3.5 h-3.5" />
          <span>{{ tab.label }}</span>
        </button>
      </div>

      <div class="hidden md:block text-[11.5px] text-slate-400 truncate">
        {{
          activeTab === 'single'
            ? '单智能体 Agno 执行 · 支持变量模板与同步 API（并发 3 / 600s）'
            : activeTab === 'swarm'
              ? '多智能体协作 · 支持变量模板与同步 API（并发 3 / 1800s）'
              : '周期性定时调度 · 基于单次或协作任务（仅控制台）'
        }}
      </div>
    </div>

    <!-- Sub-view Content Stage -->
    <div class="flex-1 min-h-0 flex overflow-hidden">
      <SingleTaskView
        v-if="activeTab === 'single'"
        :focus-task-id="focusSingleTaskId"
        @consumed-focus="focusSingleTaskId = null"
        @toast="(msg, type) => emit('toast', msg, type)"
      />
      <SwarmCenterView
        v-else-if="activeTab === 'swarm'"
        :can-manage="true"
        :pending-launch="localSwarmLaunch"
        @consumed-launch="
          localSwarmLaunch = null;
          emit('consumed-swarm-launch');
        "
        @toast="(msg, type) => emit('toast', msg, type)"
      />
      <ScheduledTaskView
        v-else
        @open-target="handleOpenTargetFromSchedule"
        @toast="(msg, type) => emit('toast', msg, type)"
      />
    </div>
  </div>
</template>
