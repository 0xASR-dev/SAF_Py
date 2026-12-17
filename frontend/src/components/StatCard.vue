<template>
  <div class="glass-card p-4">
    <div class="flex items-center gap-3">
      <div class="stat-icon" :class="`stat-icon-${color}`" aria-hidden="true">
        <svg v-if="icon === 'scans'" viewBox="0 0 24 24"><circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/></svg>
        <svg v-else-if="icon === 'critical'" viewBox="0 0 24 24"><path d="M12 3l9 16H3z"/><path d="M12 9v4M12 17h.01"/></svg>
        <svg v-else-if="icon === 'alerts'" viewBox="0 0 24 24"><path d="M18 16H6l1.5-2V9a4.5 4.5 0 019 0v5l1.5 2zM10 19h4"/></svg>
        <svg v-else viewBox="0 0 24 24"><path d="M5 19V9M12 19V5M19 19v-7"/></svg>
      </div>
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
