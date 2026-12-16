<template>
  <div class="glass-card p-4">
    <div class="flex items-center gap-3">
      <div class="text-3xl">{{ icon }}</div>
      <div>
        <p class="text-2xl font-bold" :class="colorClass">{{ value }}</p>
        <p class="text-sm text-slate-400">{{ title }}</p>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed } from 'vue'

const props = defineProps({
  title: String,
  value: [String, Number],
  icon: String,
  color: { type: String, default: 'blue' }
})

const colorClass = computed(() => {
  const colors = {
    blue: 'text-blue-400',
    red: 'text-red-400',
    orange: 'text-orange-400',
    yellow: 'text-yellow-400',
    green: 'text-green-400'
  }
  return colors[props.color] || 'text-white'
})
</script>
