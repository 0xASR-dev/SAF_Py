<template>
  <div class="fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-96 max-w-[calc(100vw-2rem)]" aria-live="assertive">
    <div
      v-for="t in toasts"
      :key="t.id"
      role="alert"
      class="flex items-start gap-3 rounded-lg border px-4 py-3 text-sm shadow-lg"
      :class="t.type === 'error'
        ? 'bg-red-950/90 border-red-700 text-red-100'
        : 'bg-emerald-950/90 border-emerald-700 text-emerald-100'"
    >
      <span class="flex-1">{{ t.message }}</span>
      <button class="opacity-70 hover:opacity-100" aria-label="Dismiss" @click="dismiss(t.id)">✕</button>
    </div>
  </div>
</template>

<script setup>
import { toasts, dismiss } from '../notify'
</script>
