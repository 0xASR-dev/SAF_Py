<template>
  <div class="flex items-center gap-3">
    <span class="text-sm text-slate-400 w-16">{{ label }}</span>
    <div class="flex-1 bg-slate-800 rounded-full h-2 overflow-hidden" role="presentation">
      <div
        class="h-full rounded-full severity-fill"
        :class="colorClass"
        :style="{ width: percentage + '%' }"
      ></div>
    </div>
    <span class="num text-sm font-medium w-8 text-right">{{ count ?? 0 }}</span>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  label: String,
  count: Number,
  color: String,
  max: { type: Number, default: 1 }
})

const percentage = computed(() => {
  return Math.min(100, ((props.count || 0) / props.max) * 100)
})

const colorClass = computed(() => {
  const colors = {
    red: 'bg-red-500',
    orange: 'bg-orange-500',
    yellow: 'bg-yellow-500',
    green: 'bg-green-500',
    blue: 'bg-blue-500'
  }
  return colors[props.color] || 'bg-slate-500'
})
</script>
