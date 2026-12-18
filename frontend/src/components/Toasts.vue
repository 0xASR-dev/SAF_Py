<template>
  <div class="toast-stack" aria-live="assertive">
    <div
      v-for="t in toasts"
      :key="t.id"
      role="alert"
      class="toast"
      :class="t.type === 'error' ? 'toast-error' : 'toast-success'"
    >
      <svg v-if="t.type === 'error'" class="toast-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg>
      <svg v-else class="toast-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M8.5 12.5l2.5 2.5 4.5-5"/></svg>
      <span class="flex-1">{{ t.message }}</span>
      <button class="toast-close" type="button" aria-label="Dismiss" @click="dismiss(t.id)">
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M7 7l10 10M17 7L7 17"/></svg>
      </button>
    </div>
  </div>
</template>

<script setup>
import { toasts, dismiss } from '../notify'
</script>
