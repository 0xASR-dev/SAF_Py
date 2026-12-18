// The static build (GitHub Pages) has no dashboard behind it, so its account links
// become one link to the source. VITE_REPO_URL is set only by the Pages workflow.
const repo = import.meta.env.VITE_REPO_URL

export const primary = repo
  ? { href: repo, label: 'Get the source' }
  : { href: '/register', label: 'Create an account' }

export const signIn = repo ? null : '/login'
