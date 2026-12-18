<template>
  <div class="modal-backdrop" @click.self="$emit('close')">
    <div class="modal-panel max-w-lg" role="dialog" aria-modal="true" aria-labelledby="new-scan-title">
      <h3 id="new-scan-title" class="modal-title">New security scan</h3>
      <p class="modal-subtitle">Runs immediately. You'll be taken to the results.</p>

      <form @submit.prevent="createScan" class="space-y-4">
        <div>
          <label for="scan-name" class="field-label">Scan name</label>
          <input
            id="scan-name" v-model="form.name"
            type="text"
            class="input-field w-full"
            placeholder="Daily security scan"
            required
            ref="firstField"
          >
        </div>

        <div>
          <label for="scan-type" class="field-label">Scan type</label>
          <select id="scan-type" v-model="form.scan_type" class="input-field w-full">
            <option value="port_scan">Port scan</option>
            <option value="vulnerability_scan">Vulnerability scan</option>
            <option value="log_analysis">Log analysis</option>
            <option value="network_monitor">Network monitor</option>
            <option value="full_scan">Full security scan</option>
          </select>
        </div>

        <div>
          <label for="scan-target" class="field-label">Target</label>
          <input
            id="scan-target" v-model="form.target"
            type="text"
            class="input-field w-full"
            :placeholder="getPlaceholder()"
            required
          >
          <p class="field-hint">{{ getHelpText() }}</p>
        </div>

        <div v-if="showPortsField">
          <label for="scan-ports" class="field-label">Ports <span class="text-slate-500 font-normal">(optional)</span></label>
          <input
            id="scan-ports" v-model="form.config.ports"
            type="text"
            class="input-field w-full"
            placeholder="1-1000 or 80,443,8080"
          >
        </div>

        <div v-if="form.scan_type === 'log_analysis'" class="flex items-start gap-2.5">
          <input id="scan-ml" v-model="form.config.ml" type="checkbox" class="mt-0.5">
          <label for="scan-ml" class="text-sm text-slate-300">
            Also run ML anomaly detection
            <span class="block text-xs text-slate-500 mt-0.5">Flags unusual lines for review (low/medium severity, never alerts)</span>
          </label>
        </div>

        <div v-if="error" class="form-error" role="alert">{{ error }}</div>

        <div class="modal-actions">
          <button type="button" @click="$emit('close')" class="btn-secondary">Cancel</button>
          <button type="submit" class="btn-primary" :disabled="loading">
            {{ loading ? 'Starting…' : 'Start scan' }}
          </button>
        </div>
      </form>
    </div>
  </div>
</template>

<script setup>
import { ref, computed, onMounted } from 'vue'
import { onKeyStroke } from '@vueuse/core'
import { useRouter } from 'vue-router'
import { scansAPI } from '../api'
import { errorMessage } from '../notify'

const emit = defineEmits(['close'])
const firstField = ref(null)
onMounted(() => firstField.value?.focus())
onKeyStroke('Escape', () => emit('close'))
const router = useRouter()

const form = ref({
  name: '',
  scan_type: 'port_scan',
  target: '',
  config: {
    ports: '',
    ml: false
  }
})
const loading = ref(false)
const error = ref('')

const showPortsField = computed(() => {
  return ['port_scan', 'vulnerability_scan', 'full_scan'].includes(form.value.scan_type)
})

const getPlaceholder = () => {
  if (form.value.scan_type === 'log_analysis') {
    return 'data/sample_logs/auth.log'
  }
  return '192.168.1.1 or a private hostname'
}

const getHelpText = () => {
  const texts = {
    port_scan: 'Private IP or hostname (allowed networks: config.yaml api.allowed_scan_networks)',
    vulnerability_scan: 'Private IP or hostname (allowed networks: config.yaml api.allowed_scan_networks)',
    log_analysis: 'Log file inside data/sample_logs or data/logs',
    network_monitor: 'Target network or leave blank for local',
    full_scan: 'Private IP or hostname for comprehensive scan'
  }
  return texts[form.value.scan_type]
}

const createScan = async () => {
  loading.value = true
  error.value = ''
  
  try {
    const scanData = {
      name: form.value.name,
      scan_type: form.value.scan_type,
      target: form.value.target,
      config: {
        ...(form.value.config.ports && { ports: form.value.config.ports }),
        ...(form.value.scan_type === 'log_analysis' && form.value.config.ml && { ml: true })
      }
    }
    
    const response = await scansAPI.create(scanData)
    emit('close')
    router.push(`/scans/${response.data.id}`)
  } catch (err) {
    error.value = errorMessage(err, 'Failed to create scan')
  } finally {
    loading.value = false
  }
}
</script>
