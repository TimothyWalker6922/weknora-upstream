<script setup lang="ts">
import { onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { get } from '@/utils/request'
import { useAuthStore } from '@/stores/auth'
import { currentLogin } from '@/utils/sessionMemory'
import type { ModelConfig } from '@/api/model'

const auth = useAuthStore()
const state = ref<'busy' | 'ready' | 'error'>('busy')
const models = ref<{name:string, type:string}[]>([])
const kinds: Record<ModelConfig['type'],string> = {
  KnowledgeQA: '对话与问答', Embedding: '文本向量', Rerank: '检索重排', VLLM: '视觉理解', ASR: '语音识别'
}
let generation = 0
async function load() {
  const id = ++generation
  const valid = currentLogin()
  models.value = []
  state.value = 'busy'
  try {
    const result = await get<{success:boolean,data:ModelConfig[]}>('/api/v1/models')
    if (!valid() || generation !== id) return
    if (!result.success || !Array.isArray(result.data)) throw Error()
    models.value = result.data.map(row => {
      const name = row.display_name || row.name
      if (!Object.hasOwn(kinds,row.type) || typeof name !== 'string' || !name.trim()) throw Error()
      return { name, type:kinds[row.type] }
    })
    state.value = 'ready'
  } catch {
    if (generation === id && valid()) state.value = 'error'
  }
}
watch(() => [auth.user?.id, auth.tenant?.id], load, {flush:'sync'})
onMounted(load)
onBeforeUnmount(() => { generation++ })
</script>

<template>
  <section class="catalog" aria-labelledby="catalog-title">
    <h2 id="catalog-title">工作区模型</h2>
    <p>这里列出当前工作区可见的模型。实际调用仍需相应授权。</p>
    <div v-if="state === 'busy'" role="status">正在读取模型清单…</div>
    <div v-else-if="state === 'error'" role="alert">
      暂时无法读取模型清单。<t-button variant="text" theme="primary" @click="load">重试</t-button>
    </div>
    <t-empty v-else-if="!models.length" description="当前工作区暂无可见模型" />
    <ul v-else>
      <li v-for="(model,i) in models" :key="i">
        <t-icon name="control-platform" aria-hidden="true" />
        <strong>{{ model.name }}</strong><t-tag theme="primary" variant="light">{{ model.type }}</t-tag>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.catalog h2 { font: var(--td-font-title-large); color: var(--td-text-color-primary); }
.catalog p { color: var(--td-text-color-secondary); margin: 8px 0 24px; }
.catalog ul { display: grid; gap: 12px; padding: 0; }
.catalog li { display: flex; gap: 12px; align-items: center; padding: 16px; border: 1px solid var(--td-component-border); border-radius: var(--td-radius-large); }
.catalog strong { overflow-wrap: anywhere; flex: 1; }
.catalog .t-icon { color: var(--td-brand-color); font-size: 20px; }
</style>
