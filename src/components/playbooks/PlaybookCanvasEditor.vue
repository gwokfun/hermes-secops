<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { VueFlow, Handle, Position } from '@vue-flow/core';
import { Background } from '@vue-flow/background';
import { Controls } from '@vue-flow/controls';
import { MiniMap } from '@vue-flow/minimap';
import '@vue-flow/core/dist/style.css';
import '@vue-flow/core/dist/theme-default.css';
import '@vue-flow/controls/dist/style.css';
import '@vue-flow/minimap/dist/style.css';
import type {
  PlaybookCapabilitiesPayload,
  PlaybookDSL,
  PlaybookEdge,
  PlaybookNode,
  PlaybookNodeCatalogItem,
  PlaybookNodeType,
  PlaybookStepLogItem,
} from '../../types';

const props = defineProps<{
  dsl: PlaybookDSL;
  capabilities: PlaybookCapabilitiesPayload | null;
  stepLogs?: PlaybookStepLogItem[];
  activeNodeId?: string | null;
  readonly?: boolean;
}>();

const emit = defineEmits<{
  (e: 'update:dsl', next: PlaybookDSL): void;
  (e: 'select-node', nodeId: string | null): void;
}>();

const selectedNodeId = ref<string | null>(null);
const edgeTargetToAdd = ref<string>('');
const edgeBranchToAdd = ref<string>('default');

const stepStatusByNode = computed<Record<string, PlaybookStepLogItem>>(() => {
  const map: Record<string, PlaybookStepLogItem> = {};
  for (const log of props.stepLogs || []) {
    map[log.node_id] = log;
  }
  return map;
});

function categoryMeta(type: PlaybookNodeType | string) {
  if (type.startsWith('trigger_')) {
    return {
      badge: '触发器',
      ring: 'border-sky-300 bg-sky-50/90',
      pill: 'bg-sky-100 text-sky-700 border-sky-200',
      dot: 'bg-sky-500',
    };
  }
  if (type.startsWith('logic_')) {
    return {
      badge: '逻辑控制',
      ring: 'border-amber-300 bg-amber-50/90',
      pill: 'bg-amber-100 text-amber-800 border-amber-200',
      dot: 'bg-amber-500',
    };
  }
  if (type.startsWith('custom_')) {
    return {
      badge: '动作 / 工具',
      ring: 'border-emerald-300 bg-emerald-50/90',
      pill: 'bg-emerald-100 text-emerald-800 border-emerald-200',
      dot: 'bg-emerald-500',
    };
  }
  return {
    badge: 'Agno 智能体',
    ring: 'border-violet-300 bg-violet-50/90',
    pill: 'bg-violet-100 text-violet-800 border-violet-200',
    dot: 'bg-violet-500',
  };
}

const vfNodes = computed(() =>
  (props.dsl.nodes || []).map((n) => ({
    id: n.id,
    type: 'playbookNode',
    position: { x: Number(n.position?.x || 60), y: Number(n.position?.y || 160) },
    data: {
      node: n,
      step: stepStatusByNode.value[n.id] || null,
      isActive: props.activeNodeId === n.id,
      isSelected: selectedNodeId.value === n.id,
    },
  }))
);

const vfEdges = computed(() =>
  (props.dsl.edges || []).map((e) => {
    const targetStep = stepStatusByNode.value[e.target];
    const animated =
      targetStep?.status === 'running' || targetStep?.status === 'waiting_approval';
    return {
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label || (e.source_handle && e.source_handle !== 'default' ? e.source_handle : ''),
      animated,
      style: {
        stroke: animated ? '#2563eb' : '#94a3b8',
        strokeWidth: animated ? 2.5 : 1.75,
      },
    };
  })
);

const selectedNode = computed<PlaybookNode | null>(() => {
  if (!selectedNodeId.value) return null;
  return (props.dsl.nodes || []).find((n) => n.id === selectedNodeId.value) || null;
});

const outgoingEdges = computed<PlaybookEdge[]>(() => {
  if (!selectedNode.value) return [];
  return (props.dsl.edges || []).filter((e) => e.source === selectedNode.value?.id);
});

const catalogGroups = computed(() => {
  const list = props.capabilities?.node_catalog || [];
  return [
    { key: 'trigger', title: '触发节点', items: list.filter((i) => i.category === 'trigger') },
    { key: 'logic', title: '逻辑控制', items: list.filter((i) => i.category === 'logic') },
    { key: 'custom', title: '自定义工具', items: list.filter((i) => i.category === 'custom') },
    { key: 'agent', title: '智能体调用', items: list.filter((i) => i.category === 'agent') },
  ];
});

function cloneDsl(): PlaybookDSL {
  return JSON.parse(JSON.stringify(props.dsl)) as PlaybookDSL;
}

function selectNode(nodeId: string | null) {
  selectedNodeId.value = nodeId;
  emit('select-node', nodeId);
}

function onNodeClick(evt: { node: { id: string } }) {
  selectNode(evt.node.id);
}

function onNodeDragStop(evt: { node: { id: string; position: { x: number; y: number } } }) {
  if (props.readonly) return;
  const next = cloneDsl();
  const target = next.nodes.find((n) => n.id === evt.node.id);
  if (target) {
    target.position = {
      x: Math.round(evt.node.position.x),
      y: Math.round(evt.node.position.y),
    };
    emit('update:dsl', next);
  }
}

function onConnect(params: { source: string; target: string; sourceHandle?: string | null }) {
  if (props.readonly) return;
  if (!params.source || !params.target || params.source === params.target) return;
  const next = cloneDsl();
  const exists = next.edges.some(
    (e) =>
      e.source === params.source &&
      e.target === params.target &&
      (e.source_handle || 'default') === (params.sourceHandle || 'default')
  );
  if (exists) return;
  const handle = params.sourceHandle || 'default';
  next.edges.push({
    id: `e-${params.source}-${params.target}-${Date.now().toString(36).slice(-4)}`,
    source: params.source,
    target: params.target,
    source_handle: handle,
    label: handle !== 'default' ? handle : undefined,
  });
  emit('update:dsl', next);
}

function addNodeFromCatalog(item: PlaybookNodeCatalogItem) {
  if (props.readonly) return;
  const next = cloneDsl();
  const idx = next.nodes.length + 1;
  const newId = `n_${item.type.replace(/^(trigger|logic|custom|agent)_/, '')}_${idx}`;
  const lastNode = next.nodes[next.nodes.length - 1];
  const posX = lastNode ? lastNode.position.x + 250 : 60;
  const posY = lastNode ? lastNode.position.y : 160;
  const created: PlaybookNode = {
    id: newId,
    type: item.type,
    label: item.label,
    position: { x: posX, y: posY },
    config: JSON.parse(JSON.stringify(item.default_config || {})),
  };
  next.nodes.push(created);
  if (selectedNodeId.value && !item.type.startsWith('trigger_')) {
    next.edges.push({
      id: `e-${selectedNodeId.value}-${newId}`,
      source: selectedNodeId.value,
      target: newId,
      source_handle: 'default',
    });
  } else if (lastNode && !item.type.startsWith('trigger_')) {
    next.edges.push({
      id: `e-${lastNode.id}-${newId}`,
      source: lastNode.id,
      target: newId,
      source_handle: 'default',
    });
  }
  emit('update:dsl', next);
  selectNode(newId);
}

function autoLayoutNodes() {
  if (props.readonly) return;
  const next = cloneDsl();
  next.nodes.forEach((n, idx) => {
    n.position = {
      x: 60 + idx * 255,
      y: 160 + (idx % 2 === 0 ? 0 : 28),
    };
  });
  emit('update:dsl', next);
}

function removeSelectedNode() {
  if (props.readonly || !selectedNode.value) return;
  const targetId = selectedNode.value.id;
  const next = cloneDsl();
  next.nodes = next.nodes.filter((n) => n.id !== targetId);
  next.edges = next.edges.filter((e) => e.source !== targetId && e.target !== targetId);
  emit('update:dsl', next);
  selectNode(next.nodes[0]?.id || null);
}

function updateSelectedLabel(label: string) {
  if (props.readonly || !selectedNode.value) return;
  const next = cloneDsl();
  const n = next.nodes.find((item) => item.id === selectedNode.value?.id);
  if (n) {
    n.label = label;
    emit('update:dsl', next);
  }
}

function updateConfigField(key: string, value: unknown) {
  if (props.readonly || !selectedNode.value) return;
  const next = cloneDsl();
  const n = next.nodes.find((item) => item.id === selectedNode.value?.id);
  if (n) {
    n.config = { ...(n.config || {}), [key]: value };
    emit('update:dsl', next);
  }
}

function addManualEdge() {
  if (props.readonly || !selectedNode.value || !edgeTargetToAdd.value) return;
  onConnect({
    source: selectedNode.value.id,
    target: edgeTargetToAdd.value,
    sourceHandle: edgeBranchToAdd.value || 'default',
  });
  edgeTargetToAdd.value = '';
}

function removeEdge(edgeId: string) {
  if (props.readonly) return;
  const next = cloneDsl();
  next.edges = next.edges.filter((e) => e.id !== edgeId);
  emit('update:dsl', next);
}

function configSummary(node: PlaybookNode): string {
  const cfg = node.config || {};
  if (node.type === 'agent_single') {
    return `Profile: ${cfg.agent || 'incident-triage'}`;
  }
  if (node.type === 'agent_swarm') {
    return `Swarm 协同 (${Array.isArray(cfg.workers) ? cfg.workers.length : 2} Workers)`;
  }
  if (node.type === 'custom_mcp') {
    return `工具: ${cfg.tool_name || 'siem_query'}`;
  }
  if (node.type === 'custom_http') {
    return `${cfg.method || 'POST'} ${String(cfg.url || '').slice(0, 28)}`;
  }
  if (node.type === 'logic_condition') {
    return String(cfg.expression || '条件分支判断').slice(0, 32);
  }
  if (node.type === 'logic_approval') {
    return `人工审批 (${cfg.assignee_role || 'platform_admin'})`;
  }
  if (node.type === 'logic_foreach') {
    return `遍历 ${cfg.items_expr || 'vars.iocs'}`;
  }
  return node.type;
}

watch(
  () => props.dsl.nodes,
  (nodes) => {
    if (selectedNodeId.value && !nodes.some((n) => n.id === selectedNodeId.value)) {
      selectedNodeId.value = nodes[0]?.id || null;
    } else if (!selectedNodeId.value && nodes.length > 0) {
      selectedNodeId.value = nodes[0].id;
    }
  },
  { immediate: true }
);
</script>

<template>
  <div class="grid grid-cols-12 gap-3 h-[610px]" data-testid="playbook-canvas-editor">
    <!-- Left Node Palette -->
    <div
      v-if="!readonly"
      class="col-span-3 bg-white border border-slate-200 rounded-lg p-3 flex flex-col overflow-hidden"
    >
      <div class="flex items-center justify-between mb-2">
        <span class="text-xs font-semibold text-slate-700 uppercase tracking-wider">
          节点组件库 (14 类)
        </span>
        <button
          type="button"
          class="text-[11px] px-2 py-0.5 rounded border border-slate-200 text-slate-600 hover:bg-slate-50"
          @click="autoLayoutNodes"
        >
          自动对齐
        </button>
      </div>
      <div class="overflow-y-auto space-y-3 pr-1 flex-1">
        <div v-for="group in catalogGroups" :key="group.key">
          <div class="text-[11px] font-semibold text-slate-500 mb-1.5">
            {{ group.title }}
          </div>
          <div class="space-y-1.5">
            <button
              v-for="item in group.items"
              :key="item.type"
              type="button"
              :data-testid="`palette-node-${item.type}`"
              class="w-full text-left p-2 rounded-md border border-slate-200 hover:border-blue-400 hover:bg-blue-50/40 transition group"
              @click="addNodeFromCatalog(item)"
            >
              <div class="flex items-center justify-between">
                <span class="text-xs font-medium text-slate-800 group-hover:text-blue-700">
                  + {{ item.label }}
                </span>
                <span
                  class="text-[10px] px-1.5 py-0.2 rounded border"
                  :class="categoryMeta(item.type).pill"
                >
                  {{ item.type }}
                </span>
              </div>
              <p class="text-[11px] text-slate-500 mt-0.5 line-clamp-1">
                {{ item.description }}
              </p>
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Center Vue Flow Canvas -->
    <div
      :class="readonly ? 'col-span-8' : 'col-span-6'"
      class="bg-slate-50 border border-slate-200 rounded-lg relative overflow-hidden"
    >
      <VueFlow
        :nodes="vfNodes"
        :edges="vfEdges"
        :fit-view-on-init="true"
        :min-zoom="0.3"
        :max-zoom="1.6"
        class="w-full h-full"
        @node-click="onNodeClick"
        @node-drag-stop="onNodeDragStop"
        @connect="onConnect"
      >
        <Background pattern-color="#cbd5e1" :gap="18" />
        <Controls />
        <MiniMap />

        <template #node-playbookNode="{ data }">
          <div
            :data-testid="`canvas-node-${data.node.id}`"
            class="w-[210px] rounded-lg border-2 shadow-sm transition-all px-3 py-2.5 bg-white cursor-pointer"
            :class="[
              categoryMeta(data.node.type).ring,
              data.isSelected ? 'ring-2 ring-blue-600 border-blue-600 shadow-md' : '',
              data.isActive ? 'ring-2 ring-amber-500 animate-pulse' : '',
            ]"
          >
            <Handle
              v-if="!data.node.type.startsWith('trigger_')"
              type="target"
              :position="Position.Left"
              class="!w-2.5 !h-2.5 !bg-slate-500"
            />
            <div class="flex items-center justify-between gap-1 mb-1">
              <span
                class="text-[10px] font-semibold px-1.5 py-0.5 rounded border"
                :class="categoryMeta(data.node.type).pill"
              >
                {{ categoryMeta(data.node.type).badge }}
              </span>
              <span
                v-if="data.step"
                class="text-[10px] font-semibold px-1.5 py-0.5 rounded"
                :class="{
                  'bg-emerald-100 text-emerald-800': data.step.status === 'succeeded',
                  'bg-blue-100 text-blue-800': data.step.status === 'running',
                  'bg-amber-100 text-amber-800': data.step.status === 'waiting_approval',
                  'bg-rose-100 text-rose-800': data.step.status === 'failed',
                }"
              >
                {{
                  data.step.status === 'waiting_approval'
                    ? '待审批'
                    : data.step.status === 'succeeded'
                      ? `完成 ${data.step.duration_ms}ms`
                      : data.step.status
                }}
              </span>
              <span v-else class="text-[10px] font-mono text-slate-400">
                {{ data.node.id }}
              </span>
            </div>
            <div class="text-xs font-semibold text-slate-900 truncate">
              {{ data.node.label }}
            </div>
            <div class="text-[11px] text-slate-600 truncate mt-0.5 font-mono">
              {{ configSummary(data.node) }}
            </div>
            <Handle
              type="source"
              :position="Position.Right"
              class="!w-2.5 !h-2.5 !bg-blue-600"
            />
          </div>
        </template>
      </VueFlow>
    </div>

    <!-- Right Node Property Inspector -->
    <div
      :class="readonly ? 'col-span-4' : 'col-span-3'"
      class="bg-white border border-slate-200 rounded-lg p-3 flex flex-col overflow-y-auto"
      data-testid="playbook-node-inspector"
    >
      <template v-if="selectedNode">
        <div class="flex items-center justify-between border-b border-slate-100 pb-2 mb-3">
          <div>
            <div class="text-xs font-semibold text-slate-800">
              节点属性配置
            </div>
            <div class="text-[11px] text-slate-500 font-mono">
              {{ selectedNode.id }} · {{ selectedNode.type }}
            </div>
          </div>
          <button
            v-if="!readonly && dsl.nodes.length > 1"
            type="button"
            data-testid="delete-selected-node-btn"
            class="text-xs text-rose-600 hover:text-rose-700 px-2 py-1 rounded border border-rose-200 hover:bg-rose-50"
            @click="removeSelectedNode"
          >
            删除节点
          </button>
        </div>

        <div class="space-y-3 text-xs flex-1">
          <div>
            <label class="block text-slate-600 font-medium mb-1">节点显示名称</label>
            <input
              :value="selectedNode.label"
              :disabled="readonly"
              type="text"
              data-testid="inspector-node-label-input"
              class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs"
              @input="updateSelectedLabel(($event.target as HTMLInputElement).value)"
            />
          </div>

          <!-- Agent Single Config -->
          <template v-if="selectedNode.type === 'agent_single'">
            <div>
              <label class="block text-slate-600 font-medium mb-1">目标智能体 Profile</label>
              <select
                :value="selectedNode.config.agent || 'incident-triage'"
                :disabled="readonly"
                data-testid="inspector-agent-select"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs bg-white"
                @change="updateConfigField('agent', ($event.target as HTMLSelectElement).value)"
              >
                <option
                  v-for="ag in capabilities?.agents || []"
                  :key="ag.name"
                  :value="ag.name"
                >
                  {{ ag.display_name }} ({{ ag.name }})
                </option>
                <option
                  v-if="!(capabilities?.agents || []).length"
                  value="incident-triage"
                >
                  告警研判智能体 (incident-triage)
                </option>
              </select>
            </div>
            <div>
              <label class="block text-slate-600 font-medium mb-1">
                研判指令模板 (支持 <code class="text-blue-600">&#123;&#123;vars.xxx&#125;&#125;</code>)
              </label>
              <textarea
                :value="String(selectedNode.config.prompt_template || '')"
                :disabled="readonly"
                rows="4"
                data-testid="inspector-prompt-textarea"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs font-mono"
                @input="updateConfigField('prompt_template', ($event.target as HTMLTextAreaElement).value)"
              />
            </div>
          </template>

          <!-- Agent Swarm Config -->
          <template v-else-if="selectedNode.type === 'agent_swarm'">
            <div>
              <label class="block text-slate-600 font-medium mb-1">协作任务总目标</label>
              <textarea
                :value="String(selectedNode.config.goal || '')"
                :disabled="readonly"
                rows="3"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs font-mono"
                @input="updateConfigField('goal', ($event.target as HTMLTextAreaElement).value)"
              />
            </div>
            <div class="grid grid-cols-2 gap-2">
              <div>
                <label class="block text-slate-600 font-medium mb-1">复核智能体 (Verifier)</label>
                <input
                  :value="String(selectedNode.config.verifier || 'biz-consult')"
                  :disabled="readonly"
                  type="text"
                  class="w-full px-2 py-1 border border-slate-300 rounded text-xs font-mono"
                  @input="updateConfigField('verifier', ($event.target as HTMLInputElement).value)"
                />
              </div>
              <div>
                <label class="block text-slate-600 font-medium mb-1">汇总智能体 (Synthesizer)</label>
                <input
                  :value="String(selectedNode.config.synthesizer || 'incident-triage')"
                  :disabled="readonly"
                  type="text"
                  class="w-full px-2 py-1 border border-slate-300 rounded text-xs font-mono"
                  @input="updateConfigField('synthesizer', ($event.target as HTMLInputElement).value)"
                />
              </div>
            </div>
          </template>

          <!-- Custom MCP Config -->
          <template v-else-if="selectedNode.type === 'custom_mcp'">
            <div>
              <label class="block text-slate-600 font-medium mb-1">MCP / 安全工具名称</label>
              <select
                :value="String(selectedNode.config.tool_name || 'siem_query')"
                :disabled="readonly"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs bg-white font-mono"
                @change="updateConfigField('tool_name', ($event.target as HTMLSelectElement).value)"
              >
                <option value="siem_query">siem_query (SIEM 日志检索)</option>
                <option value="threat_intel_lookup">threat_intel_lookup (威胁情报查询)</option>
                <option value="cmdb_asset_lookup">cmdb_asset_lookup (CMDB 资产核查)</option>
                <option value="sec_product_inspect">sec_product_inspect (安全产品策略核查)</option>
                <option
                  v-for="gt in capabilities?.gateway_tools || []"
                  :key="gt.name"
                  :value="gt.name"
                >
                  {{ gt.name }} ({{ gt.desc }})
                </option>
              </select>
            </div>
          </template>

          <!-- Custom HTTP Config -->
          <template v-else-if="selectedNode.type === 'custom_http'">
            <div class="grid grid-cols-3 gap-2">
              <div>
                <label class="block text-slate-600 font-medium mb-1">Method</label>
                <select
                  :value="String(selectedNode.config.method || 'POST')"
                  :disabled="readonly"
                  class="w-full px-2 py-1.5 border border-slate-300 rounded text-xs bg-white"
                  @change="updateConfigField('method', ($event.target as HTMLSelectElement).value)"
                >
                  <option value="POST">POST</option>
                  <option value="GET">GET</option>
                  <option value="PUT">PUT</option>
                </select>
              </div>
              <div class="col-span-2">
                <label class="block text-slate-600 font-medium mb-1">目标 URL</label>
                <input
                  :value="String(selectedNode.config.url || '')"
                  :disabled="readonly"
                  type="text"
                  class="w-full px-2 py-1.5 border border-slate-300 rounded text-xs font-mono"
                  @input="updateConfigField('url', ($event.target as HTMLInputElement).value)"
                />
              </div>
            </div>
          </template>

          <!-- Logic Condition Config -->
          <template v-else-if="selectedNode.type === 'logic_condition'">
            <div>
              <label class="block text-slate-600 font-medium mb-1">
                安全条件表达式 (AST 沙箱求值)
              </label>
              <textarea
                :value="String(selectedNode.config.expression || '')"
                :disabled="readonly"
                rows="3"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs font-mono"
                placeholder="例如: steps['n_triage'].get('confidence', 0) >= 0.8"
                @input="updateConfigField('expression', ($event.target as HTMLTextAreaElement).value)"
              />
            </div>
          </template>

          <!-- Logic Approval Config -->
          <template v-else-if="selectedNode.type === 'logic_approval'">
            <div>
              <label class="block text-slate-600 font-medium mb-1">待审批高危处置说明</label>
              <textarea
                :value="String(selectedNode.config.action_summary || '')"
                :disabled="readonly"
                rows="3"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs"
                @input="updateConfigField('action_summary', ($event.target as HTMLTextAreaElement).value)"
              />
            </div>
            <div>
              <label class="block text-slate-600 font-medium mb-1">审批 SLA 超时 (秒)</label>
              <input
                :value="Number(selectedNode.config.sla_timeout_sec || 1800)"
                :disabled="readonly"
                type="number"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs font-mono"
                @input="updateConfigField('sla_timeout_sec', Number(($event.target as HTMLInputElement).value || 1800))"
              />
            </div>
          </template>

          <!-- Logic Foreach Config -->
          <template v-else-if="selectedNode.type === 'logic_foreach'">
            <div>
              <label class="block text-slate-600 font-medium mb-1">遍历数组表达式 (items_expr)</label>
              <input
                :value="String(selectedNode.config.items_expr || 'variables.ioc_list')"
                :disabled="readonly"
                type="text"
                class="w-full px-2.5 py-1.5 border border-slate-300 rounded text-xs font-mono"
                @input="updateConfigField('items_expr', ($event.target as HTMLInputElement).value)"
              />
            </div>
          </template>

          <!-- Outgoing Edges Management -->
          <div class="pt-2 border-t border-slate-100">
            <div class="text-slate-600 font-medium mb-1.5">下游连线 ({{ outgoingEdges.length }})</div>
            <div class="space-y-1 mb-2">
              <div
                v-for="edge in outgoingEdges"
                :key="edge.id"
                class="flex items-center justify-between px-2 py-1 rounded bg-slate-50 border border-slate-200"
              >
                <span class="font-mono text-[11px] text-slate-700 truncate">
                  → {{ edge.target }}
                  <span v-if="edge.source_handle && edge.source_handle !== 'default'" class="text-blue-600">
                    [{{ edge.source_handle }}]
                  </span>
                </span>
                <button
                  v-if="!readonly"
                  type="button"
                  class="text-[11px] text-rose-600 hover:underline"
                  @click="removeEdge(edge.id)"
                >
                  断开
                </button>
              </div>
            </div>
            <div v-if="!readonly" class="flex items-center gap-1.5">
              <select
                v-model="edgeTargetToAdd"
                class="flex-1 px-2 py-1 border border-slate-300 rounded text-xs bg-white"
              >
                <option value="">选择下游节点...</option>
                <option
                  v-for="candidate in dsl.nodes.filter((n) => n.id !== selectedNode?.id)"
                  :key="candidate.id"
                  :value="candidate.id"
                >
                  {{ candidate.label }} ({{ candidate.id }})
                </option>
              </select>
              <input
                v-if="selectedNode.type === 'logic_condition' || selectedNode.type === 'logic_approval'"
                v-model="edgeBranchToAdd"
                type="text"
                placeholder="分支"
                class="w-16 px-1.5 py-1 border border-slate-300 rounded text-xs font-mono"
              />
              <button
                type="button"
                class="px-2 py-1 bg-slate-800 text-white rounded text-xs hover:bg-slate-700"
                @click="addManualEdge"
              >
                连线
              </button>
            </div>
          </div>

          <!-- Live Step Execution Output when viewing a Run -->
          <div
            v-if="stepStatusByNode[selectedNode.id]"
            class="pt-2 border-t border-slate-200 space-y-1.5"
          >
            <div class="text-xs font-semibold text-slate-800">
              DBOS 步骤执行快照 (#{{ stepStatusByNode[selectedNode.id].step_seq }})
            </div>
            <pre
              class="p-2 rounded bg-slate-900 text-slate-100 text-[11px] font-mono overflow-x-auto max-h-44"
            >{{ JSON.stringify(stepStatusByNode[selectedNode.id].output, null, 2) }}</pre>
          </div>
        </div>
      </template>
      <div v-else class="text-xs text-slate-400 py-12 text-center">
        点击画布中的任意节点查看或编辑属性
      </div>
    </div>
  </div>
</template>
