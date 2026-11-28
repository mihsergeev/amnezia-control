import React from 'react'
import { createRoot } from 'react-dom/client'
import { CascadeWizard } from '../../src/CascadeWizard'
import { I18nProvider } from '../../src/i18n'
import type { Cascade, Server } from '../../src/api'
import '../../src/index.css'
import '../../src/App.css'

const servers = [{ id: 1, name: 'Entry', host: '192.0.2.10', country: 'FI', last_check_ok: true },
  { id: 2, name: 'Exit', host: '203.0.113.20', country: 'DE', last_check_ok: true },
  { id: 3, name: 'Another exit', host: '198.51.100.30', country: 'FR', last_check_ok: true }] as Server[]
const query = new URLSearchParams(location.search)
if (query.has('nat')) {
  servers[0] = { ...servers[0], host: '192.168.1.10', country: 'KZ' }
}
const replacement = query.has('replacement') ? {
  entry_server_id: 1, transport: 'awg', address_family: 'ipv6', entry_ip: '2001:db8::10', entry_country: 'FI',
  routes: [{ destination: 'example.test', via: 'exit' }],
} as Cascade : undefined
createRoot(document.getElementById('root')!).render(
  <I18nProvider><CascadeWizard servers={servers} cascades={[]} defaultUser="panel" replacement={replacement}
    onClose={() => {}} onRemove={() => {}} onChanged={() => {}}
    onUnauthorized={() => { throw new Error('Unexpected authentication failure') }} /></I18nProvider>,
)
