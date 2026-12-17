<template>
  <div class="settings-layout">
    <section class="glass-card settings-profile">
      <div class="settings-section-heading">
        <h3>Account</h3>
        <p>Workspace identity and access level.</p>
      </div>
      <dl v-if="user" class="settings-list">
        <div>
          <dt>Username</dt>
          <dd>{{ user.username }}</dd>
        </div>
        <div>
          <dt>Email</dt>
          <dd>{{ user.email }}</dd>
        </div>
        <div>
          <dt>Full name</dt>
          <dd>{{ user.full_name || 'Not set' }}</dd>
        </div>
        <div>
          <dt>Role</dt>
          <dd>
            <span :class="user.is_admin ? 'badge badge-critical' : 'badge badge-info'">
              {{ user.is_admin ? 'Admin' : 'User' }}
            </span>
          </dd>
        </div>
      </dl>
    </section>

    <section class="glass-card settings-config">
      <div class="settings-section-heading">
        <h3>Environment</h3>
        <p>Runtime configuration is managed on the server.</p>
      </div>
      <div class="settings-code">
        <div><span># Email settings</span></div>
        <div><b>SMTP_HOST</b>=smtp.gmail.com</div>
        <div><b>SMTP_PORT</b>=587</div>
        <div><b>SMTP_USER</b>=your-email@gmail.com</div>
      </div>
      <p class="settings-note">Configure these values in <code>.env</code>. Restart the API after changes.</p>
    </section>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useAuthStore } from '../stores/auth'

const authStore = useAuthStore()
const user = computed(() => authStore.user)
</script>
