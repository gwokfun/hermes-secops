<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue';
import type { User } from 'firebase/auth';
import {
  CheckCircle2,
  CloudUpload,
  Download,
  ExternalLink,
  FileText,
  LogOut,
  X,
} from 'lucide-vue-next';
import { AGNO_RUNTIME_PLAN } from '../data/agnoRuntimePlan';
import {
  getAccessToken,
  googleLogout,
  googleSignIn,
  initGoogleAuth,
  uploadPlanToGoogleDrive,
  type DriveUploadResult,
} from '../services/googleDrive';

defineProps<{
  open: boolean;
}>();

const emit = defineEmits<{
  close: [];
  toast: [message: string, type?: 'info' | 'success' | 'warn'];
}>();

const needsAuth = ref(true);
const currentUser = ref<User | null>(null);
const isLoggingIn = ref(false);
const isUploading = ref(false);
const showConfirmDialog = ref(false);

const fileName = ref(AGNO_RUNTIME_PLAN.defaultFileName);
const uploadFormat = ref<'google-doc' | 'markdown'>('google-doc');
const uploadResult = ref<DriveUploadResult | null>(null);
const errorMessage = ref<string | null>(null);

let unsubscribeAuth: (() => void) | null = null;

onMounted(() => {
  unsubscribeAuth = initGoogleAuth(
    (user) => {
      currentUser.value = user;
      needsAuth.value = false;
    },
    () => {
      if (!getAccessToken()) {
        needsAuth.value = true;
      }
    }
  );
});

onUnmounted(() => {
  unsubscribeAuth?.();
});

async function handleSignIn() {
  isLoggingIn.value = true;
  errorMessage.value = null;
  try {
    const result = await googleSignIn();
    currentUser.value = result.user;
    needsAuth.value = false;
    emit('toast', `已登录 Google 账号：${result.user.email || result.user.displayName}`, 'success');
  } catch (err) {
    errorMessage.value =
      err instanceof Error ? err.message : 'Google 登录取消或失败';
  } finally {
    isLoggingIn.value = false;
  }
}

async function handleLogout() {
  await googleLogout();
  currentUser.value = null;
  needsAuth.value = true;
  uploadResult.value = null;
  emit('toast', '已退出 Google Drive 连接', 'info');
}

function handleDownloadLocal() {
  const blob = new Blob([AGNO_RUNTIME_PLAN.markdown], {
    type: 'text/markdown;charset=utf-8',
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${fileName.value.trim() || AGNO_RUNTIME_PLAN.defaultFileName}.md`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
  emit('toast', '已下载 Agno 运行时方案到本地', 'success');
}

function requestUploadConfirm() {
  errorMessage.value = null;
  if (needsAuth.value || !getAccessToken()) {
    errorMessage.value = '请先点击 Sign in with Google 登录后再上传至 Google Drive';
    return;
  }
  showConfirmDialog.value = true;
}

async function confirmUploadToDrive() {
  showConfirmDialog.value = false;
  isUploading.value = true;
  errorMessage.value = null;
  try {
    const result = await uploadPlanToGoogleDrive({
      fileName: fileName.value,
      content: AGNO_RUNTIME_PLAN.markdown,
      format: uploadFormat.value,
    });
    uploadResult.value = result;
    emit('toast', `已成功上传至 Google Drive：${result.name}`, 'success');
  } catch (err) {
    errorMessage.value = err instanceof Error ? err.message : '上传失败';
    if (!getAccessToken()) {
      needsAuth.value = true;
    }
  } finally {
    isUploading.value = false;
  }
}
</script>

<template>
  <div
    v-if="open"
    class="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-[2px] p-4"
    @click.self="emit('close')"
  >
    <div
      class="w-full max-w-4xl max-h-[88vh] flex flex-col rounded-xl bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] shadow-2xl overflow-hidden"
    >
      <!-- Header -->
      <div
        class="px-5 py-3.5 border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-3 shrink-0"
      >
        <div class="flex items-center gap-2.5 min-w-0">
          <div
            class="w-8 h-8 rounded-lg bg-[#1476ff]/12 text-[#1476ff] flex items-center justify-center shrink-0"
          >
            <FileText class="w-4 h-4" />
          </div>
          <div class="min-w-0">
            <h2 class="text-[15px] font-semibold truncate">
              Agno 运行时方案 {{ AGNO_RUNTIME_PLAN.version }} · 导出与上传 Google Drive
            </h2>
            <p class="text-[12px] text-slate-500 dark:text-slate-400 truncate">
              文档来源为 docs/agno-runtime-plan-v1.md
            </p>
          </div>
        </div>
        <button
          type="button"
          class="w-8 h-8 rounded-md flex items-center justify-center text-slate-500 hover:bg-slate-100 dark:hover:bg-[#232836]"
          aria-label="关闭"
          @click="emit('close')"
        >
          <X class="w-4 h-4" />
        </button>
      </div>

      <!-- Google Drive Action Bar -->
      <div
        class="px-5 py-3.5 bg-slate-50/80 dark:bg-[#14171d] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-col gap-3 shrink-0"
      >
        <div class="flex flex-wrap items-center justify-between gap-3">
          <!-- Auth State -->
          <div class="flex items-center gap-3">
            <button
              v-if="needsAuth"
              type="button"
              :disabled="isLoggingIn"
              class="inline-flex items-center gap-2.5 h-10 px-4 rounded-md bg-white dark:bg-[#20242e] border border-slate-300 dark:border-[#3b4254] text-[13.5px] font-medium text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-[#272c39] shadow-xs transition-colors disabled:opacity-60"
              @click="handleSignIn"
            >
              <svg
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 48 48"
                class="w-[18px] h-[18px] shrink-0"
              >
                <path
                  fill="#EA4335"
                  d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
                />
                <path
                  fill="#4285F4"
                  d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
                />
                <path
                  fill="#FBBC05"
                  d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
                />
                <path
                  fill="#34A853"
                  d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
                />
              </svg>
              <span>{{ isLoggingIn ? '正在登录...' : 'Sign in with Google' }}</span>
            </button>

            <div v-else class="flex items-center gap-2.5 text-[13px]">
              <span
                class="w-2 h-2 rounded-full bg-emerald-500 shrink-0"
              />
              <span class="text-slate-700 dark:text-slate-200 font-medium">
                已连接 Google Drive（{{ currentUser?.email || currentUser?.displayName }}）
              </span>
              <button
                type="button"
                class="inline-flex items-center gap-1 text-[12px] text-slate-500 hover:text-rose-500 px-2 py-1 rounded hover:bg-slate-200/60 dark:hover:bg-[#232836]"
                @click="handleLogout"
              >
                <LogOut class="w-3.5 h-3.5" />
                退出
              </button>
            </div>
          </div>

          <!-- Local download -->
          <button
            type="button"
            class="inline-flex items-center gap-1.5 h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#1d212c] text-[12.5px] font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#262b38]"
            @click="handleDownloadLocal"
          >
            <Download class="w-3.5 h-3.5" />
            下载本地 .md
          </button>
        </div>

        <!-- Upload Controls -->
        <div class="flex flex-wrap items-center gap-2.5">
          <input
            v-model="fileName"
            type="text"
            placeholder="输入上传到 Google Drive 的文档名称"
            class="flex-1 min-w-[220px] h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#1d212c] text-[13px] focus:outline-none focus:border-[#1476ff]"
          />

          <select
            v-model="uploadFormat"
            class="h-9 px-2.5 rounded-md border border-slate-300 dark:border-[#343b4d] bg-white dark:bg-[#1d212c] text-[13px] focus:outline-none focus:border-[#1476ff]"
          >
            <option value="google-doc">转为 Google Docs 文档</option>
            <option value="markdown">保留 Markdown (.md) 原文件</option>
          </select>

          <button
            type="button"
            :disabled="isUploading || needsAuth"
            class="inline-flex items-center gap-1.5 h-9 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] text-white text-[13px] font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            @click="requestUploadConfirm"
          >
            <CloudUpload class="w-4 h-4" />
            <span>{{ isUploading ? '正在上传...' : '上传到 Google Drive' }}</span>
          </button>
        </div>

        <!-- Error Alert -->
        <div
          v-if="errorMessage"
          class="px-3 py-2 rounded-md bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-800/60 text-[12.5px] text-rose-700 dark:text-rose-300"
        >
          {{ errorMessage }}
        </div>

        <!-- Upload Success Banner -->
        <div
          v-if="uploadResult"
          class="px-3.5 py-2.5 rounded-md bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800/60 flex flex-wrap items-center justify-between gap-2 text-[12.5px] text-emerald-800 dark:text-emerald-200"
        >
          <div class="flex items-center gap-2 min-w-0">
            <CheckCircle2 class="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <span class="truncate">
              已上传至 Google Drive：<strong>{{ uploadResult.name }}</strong>
            </span>
          </div>
          <a
            v-if="uploadResult.webViewLink"
            :href="uploadResult.webViewLink"
            target="_blank"
            rel="noopener noreferrer"
            class="inline-flex items-center gap-1 font-medium text-[#1476ff] dark:text-[#66a6ff] hover:underline shrink-0"
          >
            在 Google Drive 中打开
            <ExternalLink class="w-3.5 h-3.5" />
          </a>
        </div>
      </div>

      <!-- Document Preview -->
      <div class="flex-1 min-h-0 overflow-y-auto p-5 bg-white dark:bg-[#181b22]">
        <pre
          class="whitespace-pre-wrap break-words font-mono text-[12.5px] leading-6 text-slate-800 dark:text-slate-200"
        >{{ AGNO_RUNTIME_PLAN.markdown }}</pre>
      </div>
    </div>

    <!-- Explicit Confirmation Dialog before uploading/creating file in Google Drive -->
    <div
      v-if="showConfirmDialog"
      class="fixed inset-0 z-60 flex items-center justify-center bg-slate-950/55 p-4"
      @click.self="showConfirmDialog = false"
    >
      <div
        class="w-full max-w-md rounded-xl bg-white dark:bg-[#1d212c] border border-slate-200 dark:border-[#343b4d] shadow-2xl p-5 flex flex-col gap-4"
      >
        <div>
          <h3 class="text-[15px] font-semibold text-slate-900 dark:text-slate-100">
            确认上传到 Google Drive？
          </h3>
          <p class="mt-2 text-[13px] leading-5 text-slate-600 dark:text-slate-300">
            将在账号
            <strong class="text-slate-900 dark:text-slate-100">
              {{ currentUser?.email || '当前 Google 账号' }}
            </strong>
            的 Google Drive 根目录中新建文件：
          </p>
          <div
            class="mt-2.5 p-3 rounded-lg bg-slate-50 dark:bg-[#14171d] border border-slate-200 dark:border-[#2a2f3c] text-[12.5px] space-y-1"
          >
            <div>
              <span class="text-slate-500">文件名：</span>
              <span class="font-medium text-slate-800 dark:text-slate-100">
                {{
                  uploadFormat === 'markdown' && !fileName.trim().endsWith('.md')
                    ? `${fileName.trim()}.md`
                    : fileName.trim()
                }}
              </span>
            </div>
            <div>
              <span class="text-slate-500">格式：</span>
              <span class="font-medium text-slate-800 dark:text-slate-100">
                {{ uploadFormat === 'google-doc' ? 'Google Docs 文档' : 'Markdown (.md)' }}
              </span>
            </div>
          </div>
        </div>

        <div class="flex items-center justify-end gap-2">
          <button
            type="button"
            class="h-9 px-3.5 rounded-md border border-slate-300 dark:border-[#3b4254] text-[13px] text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#262b38]"
            @click="showConfirmDialog = false"
          >
            取消
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] text-white text-[13px] font-medium"
            @click="confirmUploadToDrive"
          >
            确认上传
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
