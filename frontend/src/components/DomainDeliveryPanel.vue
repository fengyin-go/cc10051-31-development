<template>
  <section class="dd-panel" data-testid="domain-delivery-panel" aria-label="按数据域授权交付影响排查">
    <header class="dd-head">
      <div>
        <h3>新交接入口：按数据域授权交付影响排查</h3>
        <p>服务端按源系统登记的数据域与责任人决定可领取关系；受限节点只返回数量，工单只持有本单已确认路径的只读凭据。</p>
      </div>
    </header>

    <div class="dd-controls">
      <label class="dd-field">
        <span>选择数据域 / 当前视角</span>
        <select
          v-model="domain"
          aria-label="选择数据域"
          data-testid="domain-select"
          @focus="loadDomains"
          @change="loadTickets"
        >
          <option value="" disabled>请选择数据域</option>
          <option v-for="item in domains" :key="item" :value="item">{{ item }}</option>
          <option v-if="domain && !domains.includes(domain)" :value="domain">{{ domain }}</option>
        </select>
      </label>
      <label class="dd-field dd-custom-domain">
        <span>或输入数据域</span>
        <input
          v-model="domain"
          aria-label="输入数据域"
          data-testid="domain-input"
          placeholder="可直接输入数据域"
          @change="loadTickets"
        />
      </label>
      <label class="dd-field dd-actor">
        <span>操作人</span>
        <input v-model="actor" data-testid="actor-input" placeholder="排查/领用责任人" />
      </label>
      <button class="btn primary" type="button" data-testid="start-domain-check" @click="startCheck()">
        发起核对
      </button>
      <button class="btn" type="button" data-testid="refresh-delivery" @click="refreshAll">
        刷新工单与视角
      </button>
    </div>

    <p v-if="errorMessage" class="error-text dd-message" role="alert" data-testid="dd-error">{{ errorMessage }}</p>
    <p v-if="successMessage" class="dd-success dd-message" role="status" data-testid="dd-success">{{ successMessage }}</p>

    <article v-if="check" class="dd-card dd-check" data-testid="check-result" :data-check-id="check.check_id">
      <div class="dd-card-title">
        <h4>核对结果 {{ check.check_id }}</h4>
        <span class="dd-badge">{{ check.domain }}</span>
        <button class="btn ghost" type="button" data-testid="reopen-check" @click="reopenCheck">
          重新打开原结果并区分当前权限
        </button>
      </div>

      <details class="dd-basis">
        <summary>查看本次核对的授权依据</summary>
        <pre data-testid="check-basis">{{ formatJson(check.authorization_basis) }}</pre>
      </details>

      <div class="dd-restricted" data-testid="restricted-summary">
        <strong>受限节点摘要：</strong>
        <span>同一来源经多路径到达同一受限资产只计一个节点；当前共</span>
        <strong class="dd-count" data-testid="restricted-count">{{ check.restricted_node_count }}</strong>
        <span class="dd-testid-alias" data-testid="restricted_node_count">{{ check.restricted_node_count }}</span>
        <span class="dd-testid-alias" data-testid="restrictedNodeCount">{{ check.restricted_node_count }}</span>
        <span>个受限节点。</span>
        <span v-for="node in check.restricted_nodes" :key="node.opaque_id" class="dd-restricted-tag">
          {{ node.opaque_id }}：{{ node.label }}
        </span>
        <p class="dd-hint">受限节点只能返回数量，不能泄露另一域标识和资产名称；同一受限资产经多路径到达时只计一个节点。{{ check.restricted_summary?.message }}</p>
      </div>

      <div v-if="!check.relations?.length" class="empty-state">当前数据域暂无可领取关系</div>

      <section
        v-for="relation in check.relations"
        :key="relation.relationship_id"
        class="dd-relation"
        :data-testid="`relation-${relation.relationship_id}`"
      >
        <div class="dd-relation-head">
          <h5>{{ relation.title }}</h5>
          <span>独立路径 {{ relation.path_count }} 条</span>
          <span>受限节点 {{ relation.restricted_node_count }} 个</span>
          <span v-if="relation.current_permission_label" class="dd-warn">{{ relation.current_permission_label }}</span>
        </div>

        <ul class="dd-path-list">
          <li v-for="path in relation.paths" :key="path.path_id" class="dd-path-item">
            <button
              type="button"
              class="link dd-path-link"
              :data-testid="`open-path-${path.path_id}`"
              @click="openPath(path)"
            >
              打开有权路径：{{ path.path_text }}
            </button>
            <span
              class="dd-permission"
              :class="path.permission_state === 'permission_lost' ? 'is-lost' : 'is-active'"
              :data-testid="`permission-${path.path_id}`"
            >
              {{ path.permission_label || path.initial_permission_label || '仍可领取' }}
            </span>
            <span v-if="path.credential_label" class="dd-credential-hint">{{ path.credential_label }}</span>
          </li>
        </ul>

        <button
          class="btn primary"
          type="button"
          :data-testid="`create-handoff-${relation.relationship_id}`"
          @click="createHandoff(relation)"
        >
          {{ relation.restricted_node_count > 0 ? '用受限节点摘要' : '用已确认真实路径' }}
          <span data-testid="generate-handoff-label">生成交接工单</span>
        </button>
      </section>

      <div v-if="activePath" class="dd-path-detail" data-testid="path-detail">
        <h5>有权路径真实边明细：{{ activePath.path_text }}</h5>
        <table class="data-table">
          <thead>
            <tr><th>边标识</th><th>上游</th><th>下游</th><th>变换</th><th>状态</th></tr>
          </thead>
          <tbody>
            <tr v-for="edge in activePath.edges" :key="edge.edge_id ?? edge.edge_key">
              <td>{{ edge.edge_key || edge.edge_id }}</td>
              <td>{{ edge.upstream }}</td>
              <td>{{ edge.downstream }}</td>
              <td>{{ edge.transform }}</td>
              <td>{{ edge.status }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </article>

    <section class="dd-tickets" data-testid="handoff-list">
      <div class="dd-card-title">
        <h4>交接工单、只读凭据链与接管资格</h4>
        <button class="btn" type="button" data-testid="load-tickets" @click="loadTickets">刷新工单</button>
      </div>

      <p v-if="!tickets.length" class="empty-state">尚未生成交接工单。</p>

      <article
        v-for="ticket in tickets"
        :key="ticket.ticket_no"
        class="dd-card dd-ticket"
        :data-testid="`ticket-${ticket.ticket_no}`"
        :data-status="ticket.status"
      >
        <div class="dd-ticket-head">
          <h5>{{ ticket.ticket_no }} · {{ ticket.title }}</h5>
          <span class="dd-badge" :data-testid="`ticket-status-${ticket.ticket_no}`">{{ ticket.status }}</span>
        </div>

        <div class="dd-grid">
          <div><span>关联源系统：</span><strong>{{ ticket.source_system }}（{{ ticket.source_system_name }}）</strong></div>
          <div><span>当前处置域：</span><strong>{{ ticket.responsible_domain }}</strong></div>
          <div><span>领用方：</span>{{ ticket.claimed_by || '尚未领用' }} / {{ ticket.claimed_domain || '—' }}</div>
          <div><span>受限节点数量：</span><strong data-testid="ticket-restricted-count">{{ ticket.restricted_node_count }}</strong>（不展示外域标识和资产名称）</div>
        </div>

        <details class="dd-basis" open>
          <summary>当时的授权依据（已处置工单展示封存依据，重新授权不改写结论）</summary>
          <pre :data-testid="`basis-${ticket.ticket_no}`">{{ formatJson(ticket.confirmed_authorization_basis || ticket.authorization_basis) }}</pre>
        </details>

        <div v-if="ticket.can_view_confirmed_paths" class="dd-confirmed" data-testid="confirmed-paths">
          <h6>本单已确认的真实可读路径</h6>
          <ul>
            <li v-for="path in ticket.confirmed_paths" :key="path.path_id">{{ path.path_text }}</li>
          </ul>
        </div>
        <p v-else class="dd-hint" data-testid="paths-hidden">当前视角没有本单授权，只能查看工单状态和受限数量，路径已隐藏。</p>

        <div v-if="currentToken(ticket)" class="dd-token" :data-testid="`token-${ticket.ticket_no}`">
          <span>限本单只读凭据：</span>
          <code>{{ currentToken(ticket) }}</code>
          <span>限本单、只读、仅覆盖 {{ ticket.confirmed_path_ids?.length || 0 }} 条已确认路径，不能直接写边。</span>
          <button class="link" type="button" :data-testid="`read-paths-${ticket.ticket_no}`" @click="readPaths(ticket)">
            持凭据核对路径
          </button>
          <button class="link" type="button" :data-testid="`try-write-edge-${ticket.ticket_no}`" @click="tryWriteEdge(ticket)">
            验证该凭据不能写边
          </button>
        </div>

        <div class="dd-actions">
          <button class="btn primary" type="button" :data-testid="`claim-${ticket.ticket_no}`" @click="claim(ticket)">
            实际领用
          </button>
          <button class="btn" type="button" :data-testid="`eligibility-${ticket.ticket_no}`" @click="eligibility(ticket)">
            从{{ domain || '当前域' }}查询未完成工作接管资格
          </button>
          <button class="btn" type="button" :data-testid="`request-takeover-${ticket.ticket_no}`" @click="requestTakeover(ticket)">
            申请接管
          </button>
          <button class="btn" type="button" :data-testid="`open-check-${ticket.ticket_no}`" @click="openTicketCheck(ticket)">
            重新打开本单血缘结果并区分权限
          </button>
          <button
            class="btn"
            type="button"
            aria-label="生成影响分析批次并核对实际取得的血缘路径"
            :data-testid="`impact-${ticket.ticket_no}`"
            @click="impactBatch(ticket)"
          >
            影响分析批次
          </button>
          <button
            class="btn"
            type="button"
            aria-label="血缘核验接收源系统登记结果"
            :data-testid="`verify-${ticket.ticket_no}`"
            @click="verifyLineage(ticket)"
          >
            血缘核验
          </button>
        </div>

        <div class="dd-form-grid">
          <label>
            <span>移交/源责任目标域</span>
            <input v-model="forms[ticket.ticket_no].targetDomain" :data-testid="`target-domain-${ticket.ticket_no}`" placeholder="例如：南域" />
          </label>
          <label>
            <span>目标责任人</span>
            <input v-model="forms[ticket.ticket_no].targetOwner" :data-testid="`target-owner-${ticket.ticket_no}`" placeholder="责任人姓名" />
          </label>
          <button
            class="btn"
            type="button"
            aria-label="移交工单并记录上一份凭据在移交步骤结束"
            :data-testid="`handoff-${ticket.ticket_no}`"
            @click="handoff(ticket)"
          >
            移交
          </button>
          <button class="btn" type="button" :data-testid="`source-transfer-${ticket.ticket_no}`" @click="transferSource(ticket)">
            源责任转交
          </button>
        </div>

        <label class="dd-conclusion">
          <span>处置结论</span>
          <input v-model="forms[ticket.ticket_no].disposition" :data-testid="`disposition-${ticket.ticket_no}`" placeholder="填写确认处置结果；结案后授权依据封存" />
        </label>
        <button
          class="btn primary"
          type="button"
          aria-label="结案处置并由源系统按确认范围更新来源关系"
          :data-testid="`close-${ticket.ticket_no}`"
          @click="close(ticket)"
        >
          结案处置
        </button>
        <p class="dd-hint">结案后由源系统按确认范围更新来源关系，再执行血缘核验接收；只读凭据不会直接写边。</p>

        <div v-if="eligibilityMap[ticket.ticket_no]" class="dd-eligibility" :data-testid="`eligibility-result-${ticket.ticket_no}`">
          <strong>{{ eligibilityMap[ticket.ticket_no].label }}</strong>
          <p>{{ eligibilityMap[ticket.ticket_no].reason }}</p>
        </div>

        <div v-if="readResultMap[ticket.ticket_no]" class="dd-read-result" :data-testid="`read-result-${ticket.ticket_no}`">
          <h6>凭据实际取得的路径</h6>
          <ul><li v-for="text in readResultMap[ticket.ticket_no].path_texts" :key="text">{{ text }}</li></ul>
        </div>

        <div v-if="writeGuardMap[ticket.ticket_no]" class="dd-write-guard error-text" :data-testid="`write-guard-${ticket.ticket_no}`">
          {{ writeGuardMap[ticket.ticket_no] }}
        </div>

        <div v-if="impactMap[ticket.ticket_no]" class="dd-batch" :data-testid="`batch-${ticket.ticket_no}`">
          <h6>影响分析批次 {{ impactMap[ticket.ticket_no].batch_id }}：{{ impactMap[ticket.ticket_no].status }}</h6>
          <p>{{ impactMap[ticket.ticket_no].message }}</p>
          <p>实际取得 {{ impactMap[ticket.ticket_no].obtained_path_ids?.length }} 条；缺失 {{ impactMap[ticket.ticket_no].missing_path_ids?.length }} 条。</p>
        </div>

        <div v-if="ticket.lineage_verification" class="dd-verification" :data-testid="`verification-${ticket.ticket_no}`">
          <h6>{{ ticket.lineage_verification.verification_id }} · {{ ticket.lineage_verification.status }}</h6>
          <p>{{ ticket.lineage_verification.message }}</p>
        </div>

        <ol class="dd-events" data-testid="event-chain">
          <li v-for="event in ticket.events" :key="event.id" :data-testid="`event-${event.event_type}`">
            <span class="dd-event-step">{{ event.step }}</span>
            <span>{{ event.detail }}</span>
            <small v-if="event.previous_credential_id">
              上一份凭据 {{ event.previous_credential_id }} 结束于：{{ event.previous_credential_ended_step }}
            </small>
            <small v-if="event.credential_id">当前凭据：{{ event.credential_id }}</small>
          </li>
        </ol>
      </article>
    </section>

    <section class="dd-card dd-auth-changes" data-testid="authorization-changes">
      <div class="dd-card-title">
        <h4>源系统授权变化追溯</h4>
        <button class="btn" type="button" data-testid="load-auth-changes" @click="loadAuthChanges">刷新授权变化</button>
      </div>
      <p v-if="!authChanges.length" class="dd-hint">暂无授权变化；从工单执行“源责任转交”后，这里会保留排查单与凭据追溯链。</p>
      <ul v-else class="dd-auth-list">
        <li v-for="change in authChanges" :key="change.id" :data-testid="`auth-change-${change.id}`">
          <strong>{{ change.source_system }}</strong>：{{ change.from_domain }} / {{ change.from_owner }}
          → {{ change.to_domain }} / {{ change.to_owner }}；
          <span v-if="change.ticket_id">排查单 {{ change.ticket_id }}；</span>
          <span v-if="change.credential_id" :data-testid="`auth-change-credential-${change.id}`">
            追溯凭据 <code>{{ change.credential_id }}</code>；
          </span>
          <span>原只读凭据撤销：{{ change.read_credentials_revoked ? '是' : '否' }}</span>
        </li>
      </ul>
    </section>
  </section>
</template>

<script setup lang="ts">
import { onBeforeUnmount, onMounted, reactive, ref } from 'vue'

import { request } from '@/api/client'

type AnyRecord = Record<string, any>

const props = defineProps<{ moduleKey?: string }>()

const domains = ref<string[]>([])
const domain = ref('')
const actor = ref('当前排查人')
const check = ref<AnyRecord | null>(null)
const tickets = ref<AnyRecord[]>([])
const activePath = ref<AnyRecord | null>(null)
const errorMessage = ref('')
const successMessage = ref('')
const tokenStore = reactive<Record<string, string>>({})
const forms = reactive<Record<string, AnyRecord>>({})
const eligibilityMap = reactive<Record<string, AnyRecord>>({})
const readResultMap = reactive<Record<string, AnyRecord>>({})
const writeGuardMap = reactive<Record<string, string>>({})
const impactMap = reactive<Record<string, AnyRecord>>({})
const authChanges = ref<AnyRecord[]>([])

function formatJson(value: unknown): string {
  return JSON.stringify(value ?? {}, null, 2)
}

function ticketForm(ticketNo: string): AnyRecord {
  if (!forms[ticketNo]) {
    forms[ticketNo] = { targetDomain: '南域', targetOwner: '', disposition: '已按确认范围核对并完成处置' }
  }
  return forms[ticketNo]
}

function ensureForms(): void {
  for (const ticket of tickets.value) ticketForm(ticket.ticket_no)
}

function currentToken(ticket: AnyRecord): string {
  const listedActive = Array.isArray(ticket.credentials)
    ? ticket.credentials.find((item: AnyRecord) => item.token && item.status === 'active')
    : null
  const listedIssued = Array.isArray(ticket.credentials)
    ? ticket.credentials.find((item: AnyRecord) => item.token && item.status === 'issued')
    : null
  const token = ticket.active_credential?.token
    || tokenStore[ticket.ticket_no]
    || listedActive?.token
    || listedIssued?.token
    || ''
  if (token) tokenStore[ticket.ticket_no] = token
  return token
}

async function parseResponse(response: Response): Promise<AnyRecord> {
  const data = await response.json().catch(() => ({}))
  if (!response.ok || data.ok === false) {
    throw new Error(data.message || `请求失败（${response.status}）`)
  }
  return data
}

async function api(path: string, init?: RequestInit): Promise<AnyRecord> {
  const response = await request(path, init)
  return parseResponse(response)
}

async function loadDomains(): Promise<void> {
  try {
    const data = await api('/api/domain-delivery/domains')
    domains.value = data.domains || data.items || []
    if (!domain.value && domains.value.includes('北域')) domain.value = '北域'
    else if (!domain.value && domains.value[0]) domain.value = domains.value[0]
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '数据域加载失败'
  }
}

async function loadTickets(): Promise<void> {
  errorMessage.value = ''
  try {
    const query = domain.value ? `?viewer_domain=${encodeURIComponent(domain.value)}` : ''
    const data = await api(`/api/domain-delivery/handoffs${query}`)
    tickets.value = data.items || []
    ensureForms()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '工单加载失败'
  }
}

async function loadAuthChanges(): Promise<void> {
  try {
    const data = await api('/api/domain-delivery/authorization-changes')
    authChanges.value = data.items || []
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '授权变化记录加载失败'
  }
}

async function refreshAll(): Promise<void> {
  await loadDomains()
  await loadTickets()
  await loadAuthChanges()
  successMessage.value = '已刷新数据域、工单和当前授权视角'
}

async function startCheck(sourceRef?: string | number): Promise<void> {
  errorMessage.value = ''
  successMessage.value = ''
  activePath.value = null
  try {
    check.value = await api('/api/domain-delivery/checks', {
      method: 'POST',
      body: JSON.stringify({
        domain: domain.value,
        actor: actor.value,
        source_system_id: sourceRef,
      }),
    })
    successMessage.value = `核对完成：${check.value.check_id}，受限节点 ${check.value.restricted_node_count} 个`
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '发起核对失败'
  }
}

function handleSourceHandoff(event: Event): void {
  const source = (event as CustomEvent<{ source?: AnyRecord }>).detail?.source
  if (!source) return
  domain.value = String(source['数据域'] || domain.value || '')
  if (source['责任人']) actor.value = String(source['责任人'])
  void loadDomains().then(() => startCheck(Number(source.id) || String(source['系统标识'])))
}

async function reopenCheck(): Promise<void> {
  if (!check.value) return
  errorMessage.value = ''
  try {
    check.value = await api(`/api/domain-delivery/checks/${check.value.check_id}/reopen`, {
      method: 'POST',
      body: JSON.stringify({ domain: domain.value }),
    })
    successMessage.value = '原结果已重新打开：仍可领取与已失去权限的路径已分别标记'
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '重新打开结果失败'
  }
}

async function openTicketCheck(ticket: AnyRecord): Promise<void> {
  if (!ticket.check_id) {
    errorMessage.value = '该工单没有关联的核对结果'
    return
  }
  errorMessage.value = ''
  try {
    const viewerDomain = domain.value || ticket.domain
    check.value = await api(
      `/api/domain-delivery/checks/${ticket.check_id}/reopen`,
      {
        method: 'POST',
        body: JSON.stringify({ domain: viewerDomain, credential_token: currentToken(ticket) }),
      },
    )
    successMessage.value = '原血缘结果已重新打开：仍可领取与已失去权限的部分已分别标记'
    document.querySelector('[data-testid="check-result"]')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '打开原核对结果失败'
  }
}

function openPath(path: AnyRecord): void {
  activePath.value = path
}

async function createHandoff(relation: AnyRecord): Promise<void> {
  errorMessage.value = ''
  successMessage.value = ''
  try {
    const ticket = await api('/api/domain-delivery/handoffs', {
      method: 'POST',
      body: JSON.stringify({
        check_id: relation.check_id || check.value?.check_id,
        relationship_id: relation.relationship_id,
        domain: domain.value,
        actor: actor.value,
        confirmed_path_ids: relation.paths.map((path: AnyRecord) => path.path_id),
      }),
    })
    tickets.value = [ticket, ...tickets.value.filter((item) => item.ticket_no !== ticket.ticket_no)]
    ticketForm(ticket.ticket_no)
    if (ticket.active_credential?.token) tokenStore[ticket.ticket_no] = ticket.active_credential.token
    successMessage.value = `已生成 ${ticket.ticket_no}，并发放限本单只读凭据`
    await loadTickets()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '生成交接工单失败'
  }
}

async function claim(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  try {
    const updated = await api(`/api/domain-delivery/handoffs/${ticket.ticket_no}/claim`, {
      method: 'POST',
      body: JSON.stringify({ domain: domain.value, actor: actor.value }),
    })
    upsertTicket(updated)
    if (updated.active_credential?.token) tokenStore[ticket.ticket_no] = updated.active_credential.token
    successMessage.value = `${ticket.ticket_no} 已实际领用，凭据链已记录`
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '领用失败'
  }
}

function upsertTicket(updated: AnyRecord): void {
  const index = tickets.value.findIndex((item) => item.ticket_no === updated.ticket_no)
  if (index >= 0) tickets.value[index] = updated
  else tickets.value.unshift(updated)
  ticketForm(updated.ticket_no)
}

async function eligibility(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  try {
    const query = domain.value ? `?domain=${encodeURIComponent(domain.value)}` : ''
    eligibilityMap[ticket.ticket_no] = await api(
      `/api/domain-delivery/handoffs/${ticket.ticket_no}/takeover-eligibility${query}`,
    )
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '接管资格查询失败'
  }
}

async function requestTakeover(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  try {
    eligibilityMap[ticket.ticket_no] = await api(
      `/api/domain-delivery/handoffs/${ticket.ticket_no}/request-takeover`,
      { method: 'POST', body: JSON.stringify({ domain: domain.value, actor: actor.value }) },
    )
    successMessage.value = '接管申请已记录，需原处置方显式移交后才能领用'
    await loadTickets()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '申请接管失败'
  }
}

async function handoff(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  const form = ticketForm(ticket.ticket_no)
  try {
    const updated = await api(`/api/domain-delivery/handoffs/${ticket.ticket_no}/handoff`, {
      method: 'POST',
      body: JSON.stringify({
        domain: domain.value,
        actor: actor.value,
        target_domain: form.targetDomain,
        target_owner: form.targetOwner,
        credential_token: currentToken(ticket),
      }),
    })
    upsertTicket(updated)
    if (updated.active_credential?.token) tokenStore[ticket.ticket_no] = updated.active_credential.token
    successMessage.value = `工单已移交至 ${form.targetDomain}，上一份凭据结束步骤为“移交”`
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '移交失败'
  }
}

async function transferSource(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  const form = ticketForm(ticket.ticket_no)
  try {
    await api(`/api/source_system/${ticket.source_system_id}/transfer`, {
      method: 'POST',
      body: JSON.stringify({
        数据域: form.targetDomain,
        责任人: form.targetOwner,
        ticket_id: ticket.ticket_no,
        credential_id: currentToken(ticket),
        actor: actor.value,
        reason: '来源责任跨域交接',
      }),
    })
    successMessage.value = `源责任已转到 ${form.targetDomain}；授权变化可追溯到 ${currentToken(ticket)}，原凭据不撤销`
    await loadDomains()
    await loadTickets()
    await loadAuthChanges()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '源责任转交失败'
  }
}

async function readPaths(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  try {
    const token = currentToken(ticket)
    readResultMap[ticket.ticket_no] = await api(`/api/domain-delivery/credentials/${encodeURIComponent(token)}/read`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '凭据读取失败'
  }
}

async function tryWriteEdge(ticket: AnyRecord): Promise<void> {
  const token = currentToken(ticket)
  writeGuardMap[ticket.ticket_no] = ''
  try {
    const response = await request('/api/lineage_graph', {
      method: 'POST',
      body: JSON.stringify({
        values: {
          血缘边标识: `forbidden-write-${ticket.ticket_no}`,
          上游节点: ticket.source_system,
          下游节点: 'FORBIDDEN_DIRECT_WRITE',
        },
        credential_token: token,
      }),
    })
    const data = await response.json().catch(() => ({}))
    if (response.ok && data.ok !== false) {
      writeGuardMap[ticket.ticket_no] = '异常：只读凭据竟然写入了边'
    } else {
      writeGuardMap[ticket.ticket_no] = data.message || '只读凭据不能直接写边，服务端已拒绝'
    }
  } catch (error) {
    writeGuardMap[ticket.ticket_no] = error instanceof Error ? error.message : '写边已被拦截'
  }
}

async function close(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  const form = ticketForm(ticket.ticket_no)
  try {
    const updated = await api(`/api/domain-delivery/handoffs/${ticket.ticket_no}/close`, {
      method: 'POST',
      body: JSON.stringify({
        domain: domain.value,
        actor: actor.value,
        credential_token: currentToken(ticket),
        disposition: form.disposition,
      }),
    })
    upsertTicket(updated.ticket || updated)
    successMessage.value = `${ticket.ticket_no} 已结清；授权依据已封存，源系统已按确认范围登记`
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '结案失败'
  }
}

async function verifyLineage(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  try {
    const result = await api(`/api/domain-delivery/handoffs/${ticket.ticket_no}/verify-lineage`, {
      method: 'POST',
      body: JSON.stringify({ domain: domain.value, actor: actor.value }),
    })
    if (result.ticket) upsertTicket(result.ticket)
    successMessage.value = result.message || '血缘核验完成'
    await loadTickets()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '血缘核验失败'
  }
}

async function impactBatch(ticket: AnyRecord): Promise<void> {
  errorMessage.value = ''
  try {
    impactMap[ticket.ticket_no] = await api('/api/domain-delivery/impact-batches', {
      method: 'POST',
      body: JSON.stringify({
        ticket_id: ticket.ticket_no,
        domain: domain.value,
        credential_token: currentToken(ticket),
      }),
    })
    successMessage.value = '影响分析批次已核对实际取得的血缘路径'
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '影响分析批次生成失败'
  }
}

void props
function handleSourceChanged(): void {
  void loadDomains()
  void loadTickets()
}

onMounted(async () => {
  window.addEventListener('dd:source-handoff', handleSourceHandoff as EventListener)
  window.addEventListener('dd:source-changed', handleSourceChanged)
  await loadDomains()
  await loadTickets()
  await loadAuthChanges()
})

onBeforeUnmount(() => {
  window.removeEventListener('dd:source-handoff', handleSourceHandoff as EventListener)
  window.removeEventListener('dd:source-changed', handleSourceChanged)
})
</script>

<style scoped>
.dd-panel { margin: 12px 0 16px; padding: 14px; border: 1px solid #b9d0f5; border-radius: 12px; background: #f8fbff; }
.dd-head h3 { margin: 0 0 4px; font-size: 17px; }
.dd-head p { margin: 0; color: var(--muted); font-size: 13px; }
.dd-controls { display: flex; flex-wrap: wrap; gap: 12px; align-items: flex-end; margin: 12px 0; }
.dd-field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); }
.dd-field input, .dd-field select { min-width: 260px; padding: 7px 10px; border: 1px solid var(--border); border-radius: 6px; font-size: 13px; background: #fff; }
.dd-actor input { min-width: 160px; }
.dd-custom-domain input { min-width: 170px; }
.dd-message { margin: 8px 0; padding: 8px 10px; border-radius: 6px; }
.dd-success { color: #067647; background: #ecfdf3; border: 1px solid #abefc6; }
.dd-card { background: #fff; border: 1px solid var(--border); border-radius: 10px; padding: 12px; margin: 10px 0; }
.dd-card-title { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.dd-card-title h4, .dd-ticket h5 { margin: 0; }
.dd-badge { background: #e0edff; color: #175cd3; border-radius: 999px; padding: 2px 9px; font-size: 12px; }
.dd-basis { margin: 10px 0; }
.dd-basis pre { max-height: 220px; overflow: auto; background: #101828; color: #e4e7ec; padding: 10px; border-radius: 8px; font-size: 11px; }
.dd-restricted { padding: 10px; background: #fff7ed; border: 1px solid #fedf89; border-radius: 8px; font-size: 13px; }
.dd-count { color: #b54708; font-size: 16px; margin: 0 3px; }
.dd-testid-alias { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
.dd-restricted-tag { display: inline-block; margin-left: 8px; padding: 1px 7px; background: #fffaeb; border: 1px solid #fedf89; border-radius: 999px; }
.dd-hint { color: var(--muted); font-size: 12px; margin: 6px 0 0; }
.dd-relation { border-top: 1px solid #eef2f6; padding: 10px 0; }
.dd-relation-head { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; font-size: 13px; }
.dd-relation-head h5 { font-size: 14px; }
.dd-warn { color: #b42318; }
.dd-path-list { margin: 8px 0; padding-left: 0; list-style: none; }
.dd-path-item { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; padding: 5px 0; border-bottom: 1px dashed #e4e7ec; font-size: 13px; }
.dd-path-link { text-align: left; }
.dd-permission { border-radius: 999px; padding: 1px 8px; font-size: 12px; }
.dd-permission.is-active { color: #067647; background: #ecfdf3; }
.dd-permission.is-lost { color: #b42318; background: #fef3f2; }
.dd-credential-hint { color: #175cd3; font-size: 12px; }
.dd-path-detail { margin-top: 10px; }
.dd-tickets { margin-top: 16px; }
.dd-ticket-head { display: flex; justify-content: space-between; gap: 10px; align-items: center; }
.dd-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 6px 12px; margin: 8px 0; font-size: 13px; }
.dd-confirmed { background: #f0f9ff; border: 1px solid #b9e6fe; border-radius: 8px; padding: 8px 10px; font-size: 13px; }
.dd-token { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin: 8px 0; padding: 8px; background: #f6f8fb; border-radius: 8px; font-size: 12px; }
.dd-token code { background: #101828; color: #d1e9ff; padding: 2px 6px; border-radius: 4px; }
.dd-actions { display: flex; gap: 8px; flex-wrap: wrap; margin: 10px 0; }
.dd-form-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; align-items: end; margin: 8px 0; }
.dd-form-grid label, .dd-conclusion { display: flex; flex-direction: column; gap: 4px; font-size: 12px; color: var(--muted); }
.dd-form-grid input, .dd-conclusion input { padding: 7px 9px; border: 1px solid var(--border); border-radius: 6px; font-size: 13px; }
.dd-conclusion { display: flex; margin: 8px 0; }
.dd-eligibility, .dd-read-result, .dd-batch, .dd-verification { margin: 8px 0; padding: 8px 10px; border-radius: 8px; background: #f9fafb; border: 1px solid #e4e7ec; font-size: 13px; }
.dd-write-guard { display: block; margin: 8px 0; }
.dd-events { margin: 10px 0 0; padding-left: 20px; font-size: 12px; }
.dd-events li { margin-bottom: 6px; }
.dd-event-step { display: inline-block; min-width: 110px; font-weight: 700; color: #175cd3; }
.dd-events small { display: block; color: var(--muted); }
.dd-auth-list { margin: 8px 0 0; padding-left: 18px; font-size: 13px; line-height: 1.7; }
.dd-auth-list code, .dd-token code { font-size: 11px; }
</style>
