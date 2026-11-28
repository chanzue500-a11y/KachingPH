import { useEffect, useState, type FormEvent } from 'react'
import './App.css'

type Page = 'landing' | 'login' | 'signup' | 'dashboard'
type LocalAccount = {
  name: string
  email: string
  salt: string
  passwordHash: string
  recoverySalt?: string
  recoveryHash?: string
}

type LoanPayment = {
  id: string
  amount: number
  paidAt: string
}

type Loan = {
  id: string
  person: string
  amount: number
  paid: number
  dueDate: string
  createdAt: string
  contactPhone?: string
  contactLink?: string
  note?: string
  payments?: LoanPayment[]
  archived?: boolean
}

type LoanStatus = 'active' | 'overdue' | 'paid'
type LoanFilter = 'unarchived' | 'all' | 'active' | 'overdue' | 'paid' | 'archived'

type SignupConfirmation = {
  email: string
  recoveryCode: string
}

const accountsStorageKey = 'kachingph.localAccounts.v1'
const lastLoginEmailStorageKey = 'kachingph.lastLoginEmail.v1'
const invalidGmailNotice = 'Gumamit ng Gmail address na nagtatapos sa @gmail.com.'

function isGmailAddress(email: string): boolean {
  return /^[^\s@]+@gmail\.com$/i.test(email)
}

type PasswordCredentialFactory = new (data: {
  id: string
  password: string
  name?: string
}) => Credential

async function savePasswordWithBrowser(email: string, password: string, name: string): Promise<boolean> {
  const PasswordCredentialConstructor =
    (window as Window & { PasswordCredential?: PasswordCredentialFactory }).PasswordCredential
  if (!PasswordCredentialConstructor || !navigator.credentials?.store) return false

  const credential = new PasswordCredentialConstructor({ id: email, password, name })
  return Boolean(await navigator.credentials.store(credential))
}

function readLastLoginEmail(): string {
  try {
    return localStorage.getItem(lastLoginEmailStorageKey) ?? ''
  } catch (error) {
    console.error('Hindi mabasa ang huling ginamit na email:', error)
    return ''
  }
}

function saveLastLoginEmail(email: string): boolean {
  try {
    localStorage.setItem(lastLoginEmailStorageKey, email)
    return true
  } catch (error) {
    console.error('Hindi na-save ang huling ginamit na email:', error)
    return false
  }
}

function clearLastLoginEmail(): void {
  try {
    localStorage.removeItem(lastLoginEmailStorageKey)
  } catch (error) {
    console.error('Hindi naalis ang naka-save na email:', error)
  }
}

function loansStorageKey(email: string): string {
  return `kachingph.loans.v1.${encodeURIComponent(email)}`
}

function sanitizeMoneyInput(value: string): string {
  const numericValue = value.replace(/[^\d.]/g, '')
  const decimalIndex = numericValue.indexOf('.')
  if (decimalIndex === -1) return numericValue.slice(0, 6)

  const wholePart = numericValue.slice(0, decimalIndex).slice(0, 6)
  const decimalPart = numericValue.slice(decimalIndex + 1).replace(/\./g, '').slice(0, 2)
  return `${wholePart}.${decimalPart}`
}

function sanitizePhoneInput(value: string): string {
  return value.replace(/\D/g, '').slice(0, 11)
}

function sanitizePersonName(value: string): string {
  return value.replace(/[^\p{L}\s]/gu, '').slice(0, 25)
}

function getAllowedContactUrl(value: string): URL | null {
  try {
    const url = new URL(value)
    const allowedHosts = new Set([
      'facebook.com',
      'www.facebook.com',
      'm.me',
      'messenger.com',
      'www.messenger.com',
    ])
    if (url.protocol !== 'https:' || !allowedHosts.has(url.hostname) || url.username || url.password) return null
    return url
  } catch {
    return null
  }
}

function isLoanPayment(value: unknown): value is LoanPayment {
  return (
    typeof value === 'object' &&
    value !== null &&
    'id' in value &&
    typeof value.id === 'string' &&
    'amount' in value &&
    typeof value.amount === 'number' &&
    Number.isFinite(value.amount) &&
    value.amount > 0 &&
    'paidAt' in value &&
    typeof value.paidAt === 'string'
  )
}

function readLoans(email: string): Loan[] {
  const savedLoans = localStorage.getItem(loansStorageKey(email))
  if (!savedLoans) return []

  const parsedLoans: unknown = JSON.parse(savedLoans)
  if (
    !Array.isArray(parsedLoans) ||
    !parsedLoans.every(
      (loan): loan is Loan =>
        typeof loan === 'object' &&
        loan !== null &&
        typeof loan.id === 'string' &&
        typeof loan.person === 'string' &&
        typeof loan.amount === 'number' &&
        Number.isFinite(loan.amount) &&
        loan.amount > 0 &&
        typeof loan.paid === 'number' &&
        Number.isFinite(loan.paid) &&
        loan.paid >= 0 &&
        loan.paid <= loan.amount &&
        typeof loan.dueDate === 'string' &&
        typeof loan.createdAt === 'string' &&
        (loan.contactPhone === undefined || typeof loan.contactPhone === 'string') &&
        (loan.contactLink === undefined || typeof loan.contactLink === 'string') &&
        (loan.note === undefined || typeof loan.note === 'string') &&
        (loan.archived === undefined || typeof loan.archived === 'boolean') &&
        (loan.payments === undefined ||
          (Array.isArray(loan.payments) && loan.payments.every(isLoanPayment))),
    )
  ) {
    throw new Error('Hindi mabasa ang mga tala ng pautang sa browser na ito.')
  }

  return parsedLoans
}

function readLocalAccounts(): LocalAccount[] {
  const savedAccounts = localStorage.getItem(accountsStorageKey)
  if (!savedAccounts) return []

  const parsedAccounts: unknown = JSON.parse(savedAccounts)
  if (
    !Array.isArray(parsedAccounts) ||
    !parsedAccounts.every(
      (account): account is LocalAccount =>
        typeof account === 'object' &&
        account !== null &&
        typeof account.name === 'string' &&
        typeof account.email === 'string' &&
        typeof account.salt === 'string' &&
        typeof account.passwordHash === 'string' &&
        ((typeof account.recoverySalt === 'string' && typeof account.recoveryHash === 'string') ||
          (account.recoverySalt === undefined && account.recoveryHash === undefined)),
    )
  ) {
    throw new Error('Hindi mabasa ang naka-save na account data sa browser na ito.')
  }

  return parsedAccounts
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

function normalizeRecoveryCode(code: string): string {
  return code.replaceAll('-', '').trim().toLowerCase()
}

async function hashPassword(password: string, salt: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'])
  const saltBuffer = new ArrayBuffer(salt.byteLength)
  new Uint8Array(saltBuffer).set(salt)
  const hash = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: saltBuffer, iterations: 210_000 },
    key,
    256,
  )

  return toHex(new Uint8Array(hash))
}

function Brand() {
  return (
    <a className="brand" href="#" aria-label="KachingPH home">
      <img className="brand-logo" src="/kachingph-logo.png" alt="KachingPH" />
    </a>
  )
}

function Icon({ name }: { name: 'arrow-right' | 'arrow-left' | 'trend-up' | 'check' | 'device' | 'plus' | 'shield-check' | 'eye' | 'eye-off' | 'home' | 'list' }) {
  const paths = {
    'arrow-right': <><path d="M4 12h16" /><path d="m13 5 7 7-7 7" /></>,
    'arrow-left': <><path d="M20 12H4" /><path d="m11 5-7 7 7 7" /></>,
    'trend-up': <><path d="m4 16 6-6 4 3 6-7" /><path d="M14 6h6v6" /></>,
    check: <path d="m4 10 4 4 8-8" />,
    device: <><rect x="5" y="2.5" width="14" height="19" rx="2.5" /><path d="M10 18h4" /></>,
    plus: <><path d="M12 5v14" /><path d="M5 12h14" /></>,
    'shield-check': <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z" /><path d="m9 11 2 2 4-4" /></>,
    eye: <><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /></>,
    'eye-off': <><path d="m3 3 18 18" /><path d="M10.6 5.2A10.7 10.7 0 0 1 12 5c6.5 0 10 7 10 7a14.8 14.8 0 0 1-3.1 3.8M6.2 6.2C3.5 8 2 12 2 12s3.5 7 10 7a10.7 10.7 0 0 0 3.1-.5" /><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" /></>,
    home: <><path d="m3 10 9-7 9 7" /><path d="M5 9v12h14V9" /><path d="M9 21v-7h6v7" /></>,
    list: <><path d="M9 6h11" /><path d="M9 12h11" /><path d="M9 18h11" /><path d="M4 6h.01" /><path d="M4 12h.01" /><path d="M4 18h.01" /></>,
  }

  return (
    <svg className="icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      {paths[name]}
    </svg>
  )
}

function LandingPage({
  onLogin,
  onSignup,
  onViewTerms,
}: {
  onLogin: () => void
  onSignup: () => void
  onViewTerms: () => void
}) {
  return (
    <main className="landing-page">
      <header className="site-header page-width">
        <Brand />
        <nav className="header-actions" aria-label="Pangunahing nabigasyon">
          <button className="text-button" type="button" onClick={onLogin}>
            Mag-log in
          </button>
          <button className="button button-small button-dark" type="button" onClick={onSignup}>
            Magsimula
            <Icon name="arrow-right" />
          </button>
        </nav>
      </header>

      <section className="hero-section page-width">
        <div className="hero-copy">
          <span className="eyebrow">
            <span className="eyebrow-dot" />
            Mas maayos na usapang pera
          </span>
          <h1>
            Singilan,
            <br />
            <span>walang ilang.</span>
          </h1>
          <p className="hero-description">
            Itala ang mga pautang at bayad sa isang maayos na lugar. Para malinaw ang usapan at
            panatag ang samahan.
          </p>
          <div className="hero-actions">
            <button className="button button-dark" type="button" onClick={onSignup}>
              Magsimula
              <Icon name="arrow-right" />
            </button>
            <span className="privacy-note">
              <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                <rect x="4.25" y="8.5" width="11.5" height="8" rx="2" stroke="currentColor" strokeWidth="1.5" />
                <path d="M6.75 8.5V6a3.25 3.25 0 0 1 6.5 0v2.5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />
              </svg>
              Pribado sa device mo
            </span>
          </div>
          <div className="hero-footnote">
            <span className="avatar-stack" aria-hidden="true">
              <span>J</span>
              <span>M</span>
              <span>A</span>
            </span>
            <span>Simple, pribado, at ikaw ang may kontrol.</span>
          </div>
        </div>

        <div className="preview-wrap" aria-label="Halimbawa ng KachingPH dashboard">
          <div className="preview-orbit orbit-one" />
          <div className="preview-orbit orbit-two" />
          <div className="dashboard-preview">
            <div className="preview-topbar">
              <div>
                <span className="preview-greeting">Magandang araw,</span>
                <strong>Kaibigan 👋</strong>
              </div>
              <span className="profile-dot">K</span>
            </div>

            <div className="balance-card">
              <div className="balance-card-header">
                <span>Kasalukuyang sisingilin</span>
                <span className="balance-icon"><Icon name="trend-up" /></span>
              </div>
              <strong className="balance-amount">₱18,300</strong>
              <div className="balance-meta">
                <span>3 aktibong pautang</span>
                <span>₱45,500 lahat</span>
              </div>
              <div className="progress-track" aria-label="40 porsiyento ng pautang ay nabayaran">
                <span />
              </div>
              <span className="progress-label">40% na ang nabayaran</span>
            </div>

            <div className="preview-list-header">
              <strong>Mga pautang</strong>
              <span>Tingnan lahat</span>
            </div>
            <div className="preview-debt">
              <span className="person-avatar avatar-peach">MS</span>
              <span className="debt-person">
                <strong>Maria Santos</strong>
                <small>Due Okt 26</small>
              </span>
              <strong className="debt-value">₱7,500</strong>
            </div>
            <div className="preview-debt">
              <span className="person-avatar avatar-blue">JD</span>
              <span className="debt-person">
                <strong>Juan Dela Cruz</strong>
                <small>Due Nob 10</small>
              </span>
              <strong className="debt-value">₱4,300</strong>
            </div>
            <div className="preview-debt">
              <span className="person-avatar avatar-yellow">LP</span>
              <span className="debt-person">
                <strong>Lito P.</strong>
                <small>Due Okt 30</small>
              </span>
              <strong className="debt-value">₱2,000</strong>
            </div>
            <div className="preview-add"><Icon name="plus" /></div>
          </div>
          <div className="floating-note">
            <span className="note-check"><Icon name="check" /></span>
            <span>
              <strong>Maayos na tala</strong>
              <small>Lahat nasa iisang lugar</small>
            </span>
          </div>
          <div className="floating-coin" aria-hidden="true">₱</div>
        </div>
      </section>

      <section className="value-strip page-width" aria-label="Mga benepisyo">
        <div className="value-item">
          <span className="value-icon icon-green"><Icon name="check" /></span>
          <span>
            <strong>Madaling magtala</strong>
            <small>Walang komplikadong spreadsheet</small>
          </span>
        </div>
        <div className="value-item">
          <span className="value-icon icon-blue"><Icon name="trend-up" /></span>
          <span>
            <strong>Kitang-kita ang balanse</strong>
            <small>Alam kung magkano ang natitira</small>
          </span>
        </div>
        <div className="value-item">
          <span className="value-icon icon-lilac"><Icon name="device" /></span>
          <span>
            <strong>Pribado sa device mo</strong>
            <small>Hindi kailangan ng cloud account</small>
          </span>
        </div>
      </section>

      <footer className="landing-footer page-width">
        <span>© 2026 KachingPH</span>
        <button className="terms-link" type="button" onClick={onViewTerms}>Mga Tuntunin at Kundisyon</button>
      </footer>
    </main>
  )
}

function DashboardPage({
  account,
  onLogout,
  loginSaveNotice,
}: {
  account: Pick<LocalAccount, 'name' | 'email'>
  onLogout: () => void
  loginSaveNotice: string
}) {
  const [initialData] = useState(() => {
    try {
      return { loans: readLoans(account.email), error: '' }
    } catch (loadError) {
      console.error('Hindi mabasa ang mga tala ng pautang:', loadError)
      return {
        loans: [] as Loan[],
        error: loadError instanceof Error ? loadError.message : 'Hindi mabasa ang mga tala ng pautang.',
      }
    }
  })
  const [loans, setLoans] = useState(initialData.loans)
  const [activeForm, setActiveForm] = useState<string | null>(null)
  const [activePaymentEdit, setActivePaymentEdit] = useState<{ loanId: string; paymentId: string } | null>(null)
  const [activeLoanEdit, setActiveLoanEdit] = useState<string | null>(null)
  const [error, setError] = useState(initialData.error)
  const [pendingConfirmation, setPendingConfirmation] = useState<'logout' | 'cancel-loan' | null>(null)
  const [isLoggingOut, setIsLoggingOut] = useState(false)
  const [activeDashboardSection, setActiveDashboardSection] = useState<'overview' | 'loans' | 'add'>('overview')
  const [loanSearch, setLoanSearch] = useState('')
  const [loanFilter, setLoanFilter] = useState<LoanFilter>('unarchived')
  const [expandedLoanId, setExpandedLoanId] = useState<string | null>(null)
  const [summaryMonth, setSummaryMonth] = useState(getCurrentMonthKey)
  const [isExportSectionVisible, setIsExportSectionVisible] = useState(false)
  const [isAuthNoticeVisible, setIsAuthNoticeVisible] = useState(Boolean(loginSaveNotice))
  const [isAuthNoticeDismissing, setIsAuthNoticeDismissing] = useState(false)

  useEffect(() => {
    if (!loginSaveNotice) {
      setIsAuthNoticeVisible(false)
      setIsAuthNoticeDismissing(false)
      return
    }

    setIsAuthNoticeVisible(true)
    setIsAuthNoticeDismissing(false)
    const fadeTimeoutId = window.setTimeout(() => setIsAuthNoticeDismissing(true), 4500)
    const dismissTimeoutId = window.setTimeout(() => setIsAuthNoticeVisible(false), 5000)
    return () => {
      window.clearTimeout(fadeTimeoutId)
      window.clearTimeout(dismissTimeoutId)
    }
  }, [loginSaveNotice])

  const totalLoaned = loans.reduce((total, loan) => total + loan.amount, 0)
  const totalRemaining = loans.reduce((total, loan) => total + loan.amount - loan.paid, 0)
  const totalPaid = loans.reduce((total, loan) => total + loan.paid, 0)
  const activeLoans = loans.filter((loan) => loan.paid < loan.amount).length
  const overdueLoans = loans.filter((loan) => getLoanStatus(loan) === 'overdue').length
  const paidPercent = totalLoaned > 0 ? Math.round((totalPaid / totalLoaned) * 100) : 0
  const monthlyLoans = loans.filter((loan) => loan.createdAt.slice(0, 7) === summaryMonth)
  const monthlyLoaned = monthlyLoans.reduce((total, loan) => total + loan.amount, 0)
  const monthlyPayments = loans.reduce(
    (total, loan) =>
      total +
      (loan.payments ?? []).reduce(
        (paymentTotal, payment) =>
          paymentTotal + (payment.paidAt.slice(0, 7) === summaryMonth ? payment.amount : 0),
        0,
      ),
    0,
  )
  const visibleLoans = loans.filter((loan) => {
    const matchesSearch = loan.person.toLocaleLowerCase().includes(loanSearch.trim().toLocaleLowerCase())
    if (!matchesSearch) return false
    if (loanFilter === 'unarchived') return !loan.archived
    if (loanFilter === 'all') return true
    if (loanFilter === 'archived') return Boolean(loan.archived)
    return !loan.archived && getLoanStatus(loan) === loanFilter
  })
  function navigateToSection(section: 'overview' | 'loans' | 'add') {
    setActiveDashboardSection(section)
  }

  function openNewLoanForm() {
    setError('')
    setActiveForm(null)
    setActiveDashboardSection('add')
  }

  function getLoanExportRows(): { headers: string[]; rows: (string | number)[][] } {
    const headers = [
      'Pangalan',
      'Halaga ng pautang',
      'Kabuuang bayad',
      'Natitirang balanse',
      'Takdang petsa',
      'Petsa ng pagtatala',
      'Numero ng telepono',
      'Facebook/Messenger',
      'Tala',
      'Katayuan',
      'Halaga ng hulog',
      'Petsa ng hulog',
    ]
    const rows: (string | number)[][] = []
    for (const loan of loans) {
      const payments = loan.payments ?? []
      const baseRow = [
        loan.person,
        loan.amount,
        loan.paid,
        loan.amount - loan.paid,
        formatExportDate(loan.dueDate),
        formatExportDate(loan.createdAt),
        loan.contactPhone ?? '',
        loan.contactLink ?? '',
        loan.note ?? '',
        `${loanStatusLabel(getLoanStatus(loan))}${loan.archived ? ' (Nakatago)' : ''}`,
      ]
      if (payments.length === 0) {
        rows.push([...baseRow, '', ''])
        continue
      }

      for (const payment of payments) {
        rows.push([...baseRow, payment.amount, formatExportDate(payment.paidAt)])
      }
    }
    return { headers, rows }
  }

  function exportLoansCsv() {
    const { headers, rows } = getLoanExportRows()
    const csvRows = [headers, ...rows]
    const csv = `\uFEFF${csvRows.map((row) => row.map(escapeCsv).join(',')).join('\r\n')}`
    downloadFile('kachingph-mga-pautang.csv', csv, 'text/csv;charset=utf-8')
  }

  async function exportLoansPdf() {
    try {
      const [{ jsPDF }, { default: autoTable }] = await Promise.all([
        import('jspdf'),
        import('jspdf-autotable'),
      ])
      const { headers, rows } = getLoanExportRows()
      const document = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4' })
      document.setFontSize(16)
      document.text('KachingPH - Ulat ng mga Pautang', 14, 15)
      document.setFontSize(9)
      document.text(`Petsa ng pag-download: ${formatExportDate(new Date().toISOString())}`, 14, 21)
      document.text('Ang dating bayad na walang hiwalay na detalye ay kasama lang sa kabuuang bayad.', 14, 26)
      autoTable(document, {
        head: [headers],
        body: rows.map((row) => row.map((value, index) =>
          (index >= 1 && index <= 3 || index === 10) && typeof value === 'number'
            ? formatMoney(value).replace('₱', 'PHP ')
            : value,
        )),
        startY: 31,
        margin: { left: 10, right: 10, bottom: 14 },
        styles: { fontSize: 7, cellPadding: 2, overflow: 'linebreak' },
        headStyles: { fillColor: [35, 101, 76], textColor: [255, 255, 255] },
        alternateRowStyles: { fillColor: [241, 247, 243] },
        didDrawPage: () => {
          document.setFontSize(8)
          document.text(
            `Pahina ${document.getNumberOfPages()}`,
            document.internal.pageSize.getWidth() - 24,
            document.internal.pageSize.getHeight() - 7,
          )
        },
      })
      document.save('kachingph-mga-pautang.pdf')
    } catch (exportError) {
      console.error('Hindi nagawa ang PDF ng mga pautang:', exportError)
      setError('Hindi nagawa ang PDF. Subukan ulit.')
    }
  }

  function saveLoans(updatedLoans: Loan[]): boolean {
    try {
      localStorage.setItem(loansStorageKey(account.email), JSON.stringify(updatedLoans))
      setLoans(updatedLoans)
      setError('')
      setActiveForm(null)
      setActiveDashboardSection('loans')
      return true
    } catch (saveError) {
      console.error('Hindi na-save ang mga tala ng pautang:', saveError)
      setError(saveError instanceof Error ? saveError.message : 'Hindi na-save ang tala. Subukan ulit.')
      return false
    }
  }

  function handleAddLoan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const formData = new FormData(event.currentTarget)
    const person = sanitizePersonName(String(formData.get('person') ?? '')).trim()
    const amount = Number(formData.get('amount'))
    const dueDate = String(formData.get('due-date'))
    const contactPhone = String(formData.get('contact-phone') ?? '').trim()
    const contactLink = String(formData.get('contact-link') ?? '').trim()
    if (contactPhone && !/^\d{11}$/.test(contactPhone)) {
      setError('Dapat eksaktong 11 numero ang ilagay sa phone number.')
      return
    }
    if (contactLink && !getAllowedContactUrl(contactLink)) {
      setError('Gumamit ng secure na Facebook o Messenger link (https://facebook.com o https://m.me).')
      return
    }
    if (!person || !Number.isFinite(amount) || amount <= 0 || !dueDate) {
      setError('Pakilagay ang pangalan, halagang mas mataas sa zero, at due date.')
      return
    }

    saveLoans([
      {
        id: crypto.randomUUID(),
        person,
        amount,
        paid: 0,
        dueDate,
        createdAt: new Date().toISOString(),
        ...(contactPhone ? { contactPhone } : {}),
        ...(contactLink ? { contactLink } : {}),
      },
      ...loans,
    ])
  }

  function handleEditLoan(event: FormEvent<HTMLFormElement>, loan: Loan) {
    event.preventDefault()
    const formData = new FormData(event.currentTarget)
    const person = sanitizePersonName(String(formData.get('edit-person') ?? '')).trim()
    const amount = Number(formData.get('edit-amount'))
    const dueDate = String(formData.get('edit-due-date') ?? '')
    const contactPhone = String(formData.get('edit-contact-phone') ?? '').trim()
    const contactLink = String(formData.get('edit-contact-link') ?? '').trim()
    const note = String(formData.get('edit-note') ?? '').trim()

    if (!person) {
      setError('Ilagay ang pangalan gamit ang mga letra lamang.')
      return
    }
    if (!Number.isFinite(amount) || amount <= 0 || amount < loan.paid || amount > 999999.99) {
      setError(`Ang halaga ay dapat hindi bababa sa naibayad nang ${formatMoney(loan.paid)} at hindi lalampas sa ₱999,999.99.`)
      return
    }
    if (!dueDate) {
      setError('Piliin ang takdang petsa ng bayad.')
      return
    }
    if (contactPhone && !/^\d{11}$/.test(contactPhone)) {
      setError('Dapat eksaktong 11 numero ang ilagay sa phone number.')
      return
    }
    if (contactLink && !getAllowedContactUrl(contactLink)) {
      setError('Gumamit ng secure na Facebook o Messenger link (https://facebook.com o https://m.me).')
      return
    }

    const updatedLoans = loans.map((savedLoan) => savedLoan.id === loan.id
      ? {
          ...savedLoan,
          person,
          amount,
          dueDate,
          ...(contactPhone ? { contactPhone } : { contactPhone: undefined }),
          ...(contactLink ? { contactLink } : { contactLink: undefined }),
          ...(note ? { note } : { note: undefined }),
        }
      : savedLoan,
    )
    if (saveLoans(updatedLoans)) setActiveLoanEdit(null)
  }

  function handleRecordPayment(event: FormEvent<HTMLFormElement>, loan: Loan) {
    event.preventDefault()
    const formData = new FormData(event.currentTarget)
    const payment = Number(formData.get('payment'))
    const remaining = loan.amount - loan.paid
    if (!Number.isFinite(payment) || payment <= 0 || payment > remaining) {
      setError(`Ilagay ang bayad na mas mataas sa zero at hindi lalampas sa ${formatMoney(remaining)}.`)
      return
    }

    const paymentRecord: LoanPayment = {
      id: crypto.randomUUID(),
      amount: payment,
      paidAt: new Date().toISOString(),
    }
    saveLoans(loans.map((savedLoan) =>
      savedLoan.id === loan.id
        ? {
            ...savedLoan,
            paid: savedLoan.paid + payment,
            payments: [...(savedLoan.payments ?? []), paymentRecord],
          }
        : savedLoan,
    ))
  }

  function handleEditPayment(
    event: FormEvent<HTMLFormElement>,
    loan: Loan,
    payment: LoanPayment,
  ) {
    event.preventDefault()
    const formData = new FormData(event.currentTarget)
    const amount = Number(formData.get('payment-amount'))
    const paidDate = String(formData.get('payment-date'))
    const maxAmount = loan.amount - loan.paid + payment.amount
    if (!Number.isFinite(amount) || amount <= 0 || amount > maxAmount || !paidDate) {
      setError(`Ilagay ang halagang mas mataas sa zero at hindi lalampas sa ${formatMoney(maxAmount)}.`)
      return
    }

    const updatedLoans = loans.map((savedLoan) => {
      if (savedLoan.id !== loan.id) return savedLoan
      return {
        ...savedLoan,
        paid: savedLoan.paid + amount - payment.amount,
        payments: (savedLoan.payments ?? []).map((savedPayment) =>
          savedPayment.id === payment.id
            ? { ...savedPayment, amount, paidAt: new Date(`${paidDate}T12:00:00`).toISOString() }
            : savedPayment,
        ),
      }
    })

    if (saveLoans(updatedLoans)) setActivePaymentEdit(null)
  }

  return (
    <main className="dashboard-page">
      <header className="dashboard-header page-width">
        <Brand />
        <div className="dashboard-user">
          <span className="dashboard-greeting">Kamusta, <strong>{account.name}</strong></span>
          <button className="dashboard-logout" type="button" onClick={() => setPendingConfirmation('logout')}>Mag-log out</button>
        </div>
      </header>

      <section className="dashboard-content page-width" data-dashboard-page={activeDashboardSection}>
        <div className="dashboard-heading">
          <div>
            <span className="eyebrow"><span className="eyebrow-dot" /> Iyong talaan</span>
            <h1>
              {activeDashboardSection === 'overview'
                ? 'Dashboard'
                : activeDashboardSection === 'loans'
                  ? 'Mga pautang'
                  : 'Bagong pautang'}
            </h1>
            <p>
              {activeDashboardSection === 'overview'
                ? 'Maayos na tala, mas malinaw na usapan.'
                : activeDashboardSection === 'loans'
                  ? 'Subaybayan ang balanse at mga natanggap na bayad.'
                  : 'Ilagay ang detalye para maidagdag ang pautang.'}
            </p>
          </div>
          {activeDashboardSection !== 'add' && (
            <button className="button button-dark" type="button" onClick={openNewLoanForm}>
              <Icon name="plus" /> Magdagdag ng pautang
            </button>
          )}
        </div>

        {loginSaveNotice && (
          <div className={`dashboard-auth-notice-slot${isAuthNoticeVisible ? '' : ' is-empty'}`}>
            {isAuthNoticeVisible && (
              <p className={`dashboard-auth-notice${isAuthNoticeDismissing ? ' is-dismissing' : ''}`} role="status">
                {loginSaveNotice}
              </p>
            )}
          </div>
        )}
        {error && <p className="dashboard-error" role="alert">{error}</p>}

        {activeDashboardSection === 'add' && (
          <form className="dashboard-form dashboard-page-panel" onSubmit={handleAddLoan}>
            <div className="dashboard-form-heading">
              <span className="eyebrow"><span className="eyebrow-dot" /> Bagong tala</span>
              <h2>Bagong pautang</h2>
              <p>Ilagay ang mahahalagang detalye. Maaari mong idagdag ang contact info kung kailangan.</p>
            </div>
            <div className="dashboard-form-primary">
              <label>Pangalan
                <input
                  name="person"
                  type="text"
                  autoComplete="name"
                  placeholder="Pangalan ng uutang"
                  maxLength={25}
                  onChange={(event) => {
                    event.currentTarget.value = sanitizePersonName(event.currentTarget.value)
                  }}
                  required
                />
              </label>
              <label>Halaga ng pautang
                <input
                  name="amount"
                  type="text"
                  inputMode="decimal"
                  maxLength={8}
                  pattern="[0-9]{1,6}(\.[0-9]{0,2})?"
                  onChange={(event) => {
                    event.currentTarget.value = sanitizeMoneyInput(event.currentTarget.value)
                  }}
                  placeholder="Hal. 5000.00"
                  required
                />
              </label>
              <label>Takdang petsa ng bayad
                <input name="due-date" type="date" required />
              </label>
            </div>
            <fieldset className="dashboard-contact-section">
              <legend>Impormasyon sa pakikipag-ugnayan <span>Opsyonal</span></legend>
              <p>Para madali mong matawagan o ma-message ang taong umutang.</p>
              <div className="dashboard-contact-fields">
                <label>Numero ng telepono <span className="optional-field">(opsyonal)</span>
                  <input
                    name="contact-phone"
                    type="text"
                    inputMode="numeric"
                    autoComplete="tel-national"
                    maxLength={11}
                    pattern="[0-9]{11}"
                    onChange={(event) => {
                      event.currentTarget.value = sanitizePhoneInput(event.currentTarget.value)
                    }}
                    placeholder="11 digit, hal. 09171234567"
                  />
                  <small>Iwanang blangko kung wala; 11 numero kung maglalagay.</small>
                </label>
                <label>Facebook o Messenger link
                  <input
                    name="contact-link"
                    type="url"
                    inputMode="url"
                    maxLength={200}
                    placeholder="https://m.me/username"
                  />
                  <small>Gamitin ang profile o direktang Messenger link.</small>
                </label>
              </div>
            </fieldset>
            <div className="dashboard-form-actions">
              <button className="button button-dark button-small" type="submit">I-save ang pautang</button>
              <button className="dashboard-cancel" type="button" onClick={() => setPendingConfirmation('cancel-loan')}>Kanselahin</button>
            </div>
          </form>
        )}

        {activeDashboardSection === 'overview' && <div className="dashboard-summary dashboard-page-panel">
          <div className="dashboard-summary-cards" role="region" aria-label="Buod ng mga pautang" tabIndex={0}>
            <article className="summary-card summary-primary">
              <span>Kailangang bayaran</span>
              <strong>{formatMoney(totalRemaining)}</strong>
              <small>{activeLoans} aktibo · {overdueLoans} lampas sa due date</small>
            </article>
            <article className="summary-card">
              <span>Naipahiram sa kabuuan</span>
              <strong>{formatMoney(totalLoaned)}</strong>
              <small>{loans.length} kabuuang tala</small>
            </article>
            <article className="summary-card">
              <span>Nabayaran na</span>
              <strong>{formatMoney(totalPaid)}</strong>
              <div className="dashboard-progress" aria-label={`${paidPercent}% na ang nabayaran`}>
                <span style={{ width: `${paidPercent}%` }} />
              </div>
              <small>{paidPercent}% na ang nabayaran</small>
            </article>
          </div>
          <p className="summary-scroll-hint">I-swipe pakaliwa o pakanan para makita ang lahat ng buod</p>
          <section className="monthly-summary">
            <div className="monthly-summary-heading">
              <div>
                <h2>Galaw ng pera kada buwan</h2>
                <p>Tingnan kung magkano ang ipinahiram at naibalik.</p>
              </div>
              <label>
                <span>Buwan</span>
                <input
                  type="month"
                  value={summaryMonth}
                  onChange={(event) => setSummaryMonth(event.currentTarget.value || getCurrentMonthKey())}
                />
              </label>
            </div>
            <div className="monthly-summary-metrics">
              <article>
                <span>Bagong naipahiram</span>
                <strong>{formatMoney(monthlyLoaned)}</strong>
                <small>{monthlyLoans.length} bagong pautang</small>
              </article>
              <article>
                <span>Mga bayad na natanggap</span>
                <strong>{formatMoney(monthlyPayments)}</strong>
                <small>Mga hulog na naitala ngayong buwan</small>
              </article>
            </div>
            <p className="monthly-summary-note">Ang kabuuan ng bayad ay para lamang sa mga hulog na naitala rito. Hindi kasama ang mga dating bayad na walang petsa.</p>
          </section>
          <section className="dashboard-export">
            <div className="dashboard-export-header">
              <div>
                <h2>Magtabi ng kopya ng tala</h2>
                {isExportSectionVisible && <p>Mag-download ng hiwalay na kopya ng mga tala sa device mo.</p>}
              </div>
              <button
                className="dashboard-export-toggle"
                type="button"
                aria-expanded={isExportSectionVisible}
                onClick={() => setIsExportSectionVisible((visible) => !visible)}
              >
                {isExportSectionVisible ? 'Itago' : 'Ipakita'}
              </button>
            </div>
            {isExportSectionVisible && (
              <div className="dashboard-export-content">
                <div className="dashboard-export-actions">
                  <button className="dashboard-secondary-button" type="button" onClick={exportLoansCsv}>
                      I-download ang Excel (CSV)
                  </button>
                    <button className="dashboard-secondary-button" type="button" onClick={exportLoansPdf}>
                      I-download ang PDF
                  </button>
                </div>
                <div className="dashboard-export-help">
                    <p><strong>Excel:</strong> talaan na mabubuksan sa Excel o Google Sheets. Walang kasamang ID/hash ng system.</p>
                    <p><strong>PDF:</strong> madaling basahing ulat. Ang dating bayad na walang detalye ay nasa kabuuang bayad lang.</p>
                </div>
              </div>
            )}
          </section>
        </div>}

        {activeDashboardSection === 'loans' && <section className="dashboard-loans dashboard-page-panel">
          {loans.length > 0 && (
            <div className="loan-filters">
              <label className="loan-search">
                <span>Hanapin ang pangalan</span>
                <input
                  type="search"
                  value={loanSearch}
                  onChange={(event) => setLoanSearch(event.currentTarget.value)}
                  placeholder="Maghanap ng pangalan"
                />
              </label>
              <label className="loan-filter-select">
                <span>Ipakita</span>
                <select
                  value={loanFilter}
                  onChange={(event) => {
                    const value = event.currentTarget.value
                    if (value === 'unarchived' || value === 'all' || value === 'active' || value === 'overdue' || value === 'paid' || value === 'archived') {
                      setLoanFilter(value)
                    }
                  }}
                >
                  <option value="unarchived">Hindi nakatago</option>
                  <option value="all">Lahat ng pautang</option>
                  <option value="active">Hindi pa bayad</option>
                  <option value="overdue">Lampas sa takdang petsa</option>
                  <option value="paid">Bayad na</option>
                  <option value="archived">Nakatago</option>
                </select>
              </label>
            </div>
          )}

          {loans.length === 0 ? (
            <div className="dashboard-empty">
              <span className="empty-icon"><Icon name="plus" /></span>
              <h3>Wala pang naitalang pautang</h3>
              <p>Magdagdag ng unang tala para masubaybayan ang halaga at bayad.</p>
              <button className="button button-dark button-small" type="button" onClick={openNewLoanForm}>
                Magdagdag ng pautang <Icon name="arrow-right" />
              </button>
            </div>
          ) : visibleLoans.length === 0 ? (
            <div className="dashboard-empty dashboard-filter-empty">
              <h3>Walang tugmang pautang</h3>
              <p>Palitan ang paghahanap o filter para makita ang ibang tala.</p>
              <button
                className="dashboard-secondary-button"
                type="button"
                onClick={() => {
                  setLoanSearch('')
                  setLoanFilter('unarchived')
                }}
              >
                Ipakita ang mga hindi nakatago
              </button>
            </div>
          ) : (
            <>
            <p className="loan-results-count">Ipinapakita ang {visibleLoans.length} sa {loans.length} pautang</p>
            <div className="dashboard-loan-list">
              {visibleLoans.map((loan) => {
                const remaining = loan.amount - loan.paid
                const paymentFormOpen = activeForm === loan.id
                const detailsOpen = expandedLoanId === loan.id
                const status = getLoanStatus(loan)
                const contactUrl = loan.contactLink ? getAllowedContactUrl(loan.contactLink) : null
                return (
                  <article className={`dashboard-loan${detailsOpen ? ' is-expanded' : ''}`} key={loan.id}>
                    <span className="loan-avatar" aria-hidden="true">
                      {loan.person.split(/\s+/).slice(0, 2).map((part) => part[0]?.toUpperCase()).join('')}
                    </span>
                    <div className="loan-person">
                      <strong>{loan.person}</strong>
                      <small>Takdang petsa: {new Date(`${loan.dueDate}T00:00:00`).toLocaleDateString('fil-PH', { month: 'short', day: 'numeric', year: 'numeric' })}</small>
                      <span className={`loan-status loan-status-${status}`}>
                        {loanStatusLabel(status)}
                      </span>
                    </div>
                    <div className="loan-balance">
                      <strong>{formatMoney(remaining)}</strong>
                      <small>Natitira mula sa {formatMoney(loan.amount)}</small>
                    </div>
                    <div className="loan-actions">
                      {remaining > 0 ? (
                        <button className="loan-payment-button" type="button" onClick={() => {
                          setActiveForm(paymentFormOpen ? null : loan.id)
                          setError('')
                        }}>
                          Maglagay ng bayad
                        </button>
                      ) : (
                        <span className="loan-paid-badge"><Icon name="check" /> Bayad na</span>
                      )}
                      {remaining <= 0 && (
                        <button
                          className="loan-details-button"
                          type="button"
                          onClick={() => saveLoans(loans.map((savedLoan) =>
                            savedLoan.id === loan.id ? { ...savedLoan, archived: !savedLoan.archived } : savedLoan,
                          ))}
                        >
                          {loan.archived ? 'Ibalik sa listahan' : 'Itago sa listahan'}
                        </button>
                      )}
                      <button
                        className="loan-details-button"
                        type="button"
                        aria-expanded={detailsOpen}
                        onClick={() => setExpandedLoanId(detailsOpen ? null : loan.id)}
                      >
                        {detailsOpen ? 'Isara ang detalye' : 'Tingnan ang detalye'}
                      </button>
                    </div>
                    {paymentFormOpen && (
                      <form className="payment-form" onSubmit={(event) => handleRecordPayment(event, loan)}>
                        <label htmlFor={`payment-${loan.id}`}>Halaga ng natanggap na bayad</label>
                        <div>
                          <input
                            id={`payment-${loan.id}`}
                            name="payment"
                            type="text"
                            inputMode="decimal"
                            maxLength={8}
                            pattern="[0-9]{1,6}(\.[0-9]{0,2})?"
                            onChange={(event) => {
                              event.currentTarget.value = sanitizeMoneyInput(event.currentTarget.value)
                            }}
                            placeholder={`Hanggang ${remaining}`}
                            required
                          />
                          <button className="button button-dark button-small" type="submit">I-save</button>
                          <button
                            className="button button-small payment-cancel-button"
                            type="button"
                            onClick={() => {
                              setActiveForm(null)
                              setError('')
                            }}
                          >
                            Kanselahin
                          </button>
                        </div>
                      </form>
                    )}
                    <div
                      className={`loan-details-panel${detailsOpen ? ' is-open' : ''}`}
                      aria-hidden={!detailsOpen}
                      inert={!detailsOpen}
                    >
                      <div className="loan-details">
                        <div className="loan-details-heading">
                          <h3>Detalye ng pautang</h3>
                          <button
                            className="loan-details-button"
                            type="button"
                            onClick={() => {
                              setError('')
                              setActiveLoanEdit(activeLoanEdit === loan.id ? null : loan.id)
                            }}
                          >
                            {activeLoanEdit === loan.id ? 'Isara ang pag-edit' : 'I-edit ang detalye'}
                          </button>
                        </div>
                        {activeLoanEdit === loan.id && (
                          <form className="loan-edit-form" onSubmit={(event) => handleEditLoan(event, loan)}>
                            <label>Pangalan
                              <input
                                name="edit-person"
                                type="text"
                                maxLength={25}
                                defaultValue={loan.person}
                                onChange={(event) => {
                                  event.currentTarget.value = sanitizePersonName(event.currentTarget.value)
                                }}
                                required
                              />
                            </label>
                            <label>Halaga ng pautang
                              <input
                                name="edit-amount"
                                type="text"
                                inputMode="decimal"
                                maxLength={9}
                                pattern="[0-9]{1,6}(\.[0-9]{0,2})?"
                                defaultValue={loan.amount}
                                onChange={(event) => {
                                  event.currentTarget.value = sanitizeMoneyInput(event.currentTarget.value)
                                }}
                                required
                              />
                              <small>Hindi puwedeng mas mababa sa kabuuang naibayad na {formatMoney(loan.paid)}.</small>
                            </label>
                            <label>Takdang petsa ng bayad
                              <input name="edit-due-date" type="date" defaultValue={loan.dueDate} required />
                            </label>
                            <label>Numero ng telepono <span className="optional-field">(opsyonal)</span>
                              <input
                                name="edit-contact-phone"
                                type="text"
                                inputMode="numeric"
                                autoComplete="tel-national"
                                maxLength={11}
                                pattern="[0-9]{11}"
                                defaultValue={loan.contactPhone ?? ''}
                                onChange={(event) => {
                                  event.currentTarget.value = sanitizePhoneInput(event.currentTarget.value)
                                }}
                                placeholder="11 digit, hal. 09171234567"
                              />
                            </label>
                            <label>Facebook o Messenger link <span className="optional-field">(opsyonal)</span>
                              <input
                                name="edit-contact-link"
                                type="url"
                                inputMode="url"
                                maxLength={200}
                                defaultValue={loan.contactLink ?? ''}
                                placeholder="https://m.me/username"
                              />
                            </label>
                            <label className="loan-edit-note">Tala <span className="optional-field">(opsyonal)</span>
                              <textarea
                                name="edit-note"
                                maxLength={500}
                                defaultValue={loan.note ?? ''}
                                placeholder="Hal. Napag-usapang maghulog kada linggo"
                                rows={3}
                              />
                              <small>Hanggang 500 character.</small>
                            </label>
                            <div className="loan-edit-actions">
                              <button className="button button-dark button-small" type="submit">I-save ang pagbabago</button>
                              <button
                                className="dashboard-secondary-button"
                                type="button"
                                onClick={() => {
                                  setActiveLoanEdit(null)
                                  setError('')
                                }}
                              >
                                Kanselahin
                              </button>
                            </div>
                          </form>
                        )}
                        <dl>
                          <div><dt>Halaga ng pautang</dt><dd>{formatMoney(loan.amount)}</dd></div>
                          <div><dt>Bayad na</dt><dd>{formatMoney(loan.paid)}</dd></div>
                          <div><dt>Natitirang balanse</dt><dd>{formatMoney(remaining)}</dd></div>
                          <div><dt>Petsa ng pagtatala</dt><dd>{new Date(loan.createdAt).toLocaleDateString('fil-PH', { month: 'long', day: 'numeric', year: 'numeric' })}</dd></div>
                          {loan.note && <div className="loan-note"><dt>Tala</dt><dd>{loan.note}</dd></div>}
                          {loan.contactPhone && (
                            <div>
                              <dt>Numero ng telepono</dt>
                              <dd className="loan-contact-links">
                                <a href={`tel:${loan.contactPhone.replace(/[^\d+]/g, '')}`}>{loan.contactPhone}</a>
                                <a href={`sms:${loan.contactPhone.replace(/[^\d+]/g, '')}`}>Mag-text</a>
                              </dd>
                            </div>
                          )}
                          {loan.contactLink && (
                            <div>
                              <dt>Facebook / Messenger</dt>
                              <dd>
                                {contactUrl ? (
                                  <a href={contactUrl.toString()} target="_blank" rel="noopener noreferrer">
                                    Buksan ang chat
                                  </a>
                                ) : (
                                  <span>Hindi wastong link</span>
                                )}
                              </dd>
                            </div>
                          )}
                        </dl>
                        <h3>Mga naitalang bayad</h3>
                        {(loan.payments?.length ?? 0) > 0 ? (
                          <ul className="payment-history">
                            {                            [...(loan.payments ?? [])].reverse().map((payment) => {
                              const paymentEditOpen =
                                activePaymentEdit?.loanId === loan.id &&
                                activePaymentEdit.paymentId === payment.id
                              return (
                                <li key={payment.id}>
                                  <div className="payment-history-entry">
                                    <span>{new Date(payment.paidAt).toLocaleDateString('fil-PH', { month: 'short', day: 'numeric', year: 'numeric' })}</span>
                                    <strong>{formatMoney(payment.amount)}</strong>
                                  </div>
                                  {!paymentEditOpen && (
                                    <button
                                      className="loan-details-button payment-edit-button"
                                      type="button"
                                      onClick={() => {
                                        setError('')
                                        setActivePaymentEdit({ loanId: loan.id, paymentId: payment.id })
                                      }}
                                    >
                                      I-edit
                                    </button>
                                  )}
                                  {paymentEditOpen && (
                                    <form
                                      className="payment-history-edit"
                                      onSubmit={(event) => handleEditPayment(event, loan, payment)}
                                    >
                                      <label>
                                        <span>Halaga</span>
                                        <input
                                          name="payment-amount"
                                          type="text"
                                          inputMode="decimal"
                                          maxLength={8}
                                          pattern="[0-9]{1,6}(\.[0-9]{0,2})?"
                                          onChange={(event) => {
                                            event.currentTarget.value = sanitizeMoneyInput(event.currentTarget.value)
                                          }}
                                          defaultValue={payment.amount}
                                          required
                                        />
                                      </label>
                                      <label>
                                        <span>Petsa</span>
                                        <input
                                          name="payment-date"
                                          type="date"
                                          defaultValue={payment.paidAt.slice(0, 10)}
                                          required
                                        />
                                      </label>
                                      <div className="payment-history-edit-actions">
                                        <button className="button button-dark button-small" type="submit">I-save</button>
                                        <button
                                          className="dashboard-secondary-button"
                                          type="button"
                                          onClick={() => {
                                            setActivePaymentEdit(null)
                                            setError('')
                                          }}
                                        >
                                          Kanselahin
                                        </button>
                                      </div>
                                    </form>
                                  )}
                                </li>
                              )
                            })}
                          </ul>
                        ) : (
                          <p className="payment-history-empty">
                            {loan.paid > 0
                              ? 'May naunang bayad, pero hindi naitala ang petsa at halaga ng bawat hulog.'
                              : 'Wala pang naitatala na bayad.'}
                          </p>
                        )}
                      </div>
                    </div>
                  </article>
                )
              })}
            </div>
            </>
          )}
        </section>}
      </section>
      <nav className="dashboard-bottom-nav" aria-label="Pangunahing nabigasyon">
        <button
          className={`dashboard-nav-item${activeDashboardSection === 'overview' ? ' is-active' : ''}`}
          type="button"
          aria-current={activeDashboardSection === 'overview' ? 'page' : undefined}
          onClick={() => navigateToSection('overview')}
        >
          <Icon name="home" />
          <span>Buod</span>
        </button>
        <button
          className={`dashboard-nav-item${activeDashboardSection === 'loans' ? ' is-active' : ''}`}
          type="button"
          aria-current={activeDashboardSection === 'loans' ? 'page' : undefined}
          onClick={() => navigateToSection('loans')}
        >
          <Icon name="list" />
          <span>Mga pautang</span>
        </button>
        <button
          className={`dashboard-nav-item dashboard-nav-add${activeDashboardSection === 'add' ? ' is-active' : ''}`}
          type="button"
          aria-current={activeDashboardSection === 'add' ? 'page' : undefined}
          onClick={openNewLoanForm}
        >
          <span className="dashboard-nav-add-icon"><Icon name="plus" /></span>
          <span>Magdagdag</span>
        </button>
      </nav>
      {pendingConfirmation && (
        <div className="dashboard-confirm-backdrop">
          <section
            className="dashboard-confirm-dialog"
            role="alertdialog"
            aria-modal="true"
            aria-labelledby="dashboard-confirm-title"
            aria-describedby="dashboard-confirm-description"
          >
            <h2 id="dashboard-confirm-title">
              {pendingConfirmation === 'logout' ? 'Mag-log out?' : 'Kanselahin ang bagong pautang?'}
            </h2>
            <p id="dashboard-confirm-description">
              {pendingConfirmation === 'logout'
                ? 'Sigurado ka bang gusto mong mag-log out?'
                : 'Mawawala ang mga inilagay mo sa form. Gusto mo bang kanselahin ito?'}
            </p>
            <div className="dashboard-confirm-actions">
              <button
                className="button button-small dashboard-confirm-cancel"
                type="button"
                autoFocus
                onClick={() => setPendingConfirmation(null)}
              >
                {pendingConfirmation === 'logout' ? 'Manatili' : 'Huwag kanselahin'}
              </button>
              <button
                className="button button-dark button-small"
                type="button"
                onClick={() => {
                  const confirmation = pendingConfirmation
                  setPendingConfirmation(null)
                  if (confirmation === 'logout') {
                    setIsLoggingOut(true)
                    window.setTimeout(onLogout, 2000)
                  } else {
                    setActiveForm(null)
                    setError('')
                    setActiveDashboardSection('overview')
                  }
                }}
              >
                {pendingConfirmation === 'logout' ? 'Oo, mag-log out' : 'Oo, kanselahin'}
              </button>
            </div>
          </section>
        </div>
      )}
      {isLoggingOut && (
        <div className="login-loading-overlay" role="status" aria-live="polite">
          <div className="login-loading-content">
            <span className="login-loading-spinner" aria-hidden="true" />
            <strong>Nagla-log out...</strong>
            <span>Sandali lang habang sini-sign out ang account mo.</span>
          </div>
        </div>
      )}
    </main>
  )
}

function formatMoney(amount: number): string {
  return new Intl.NumberFormat('fil-PH', {
    style: 'currency',
    currency: 'PHP',
    maximumFractionDigits: 2,
  }).format(amount)
}

function getLoanStatus(loan: Loan): LoanStatus {
  if (loan.paid >= loan.amount) return 'paid'
  const today = new Date()
  const todayKey = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, '0')}-${String(today.getDate()).padStart(2, '0')}`
  return loan.dueDate < todayKey ? 'overdue' : 'active'
}

function loanStatusLabel(status: LoanStatus): string {
  if (status === 'paid') return 'Bayad na'
  if (status === 'overdue') return 'Lampas sa takdang petsa'
  return 'Hindi pa bayad'
}

function getCurrentMonthKey(): string {
  const now = new Date()
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`
}

function formatExportDate(value: string): string {
  if (/^\d{4}-\d{2}-\d{2}$/.test(value)) return value
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
}

function downloadFile(filename: string, contents: string, mimeType: string): void {
  const file = new Blob([contents], { type: mimeType })
  const url = URL.createObjectURL(file)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.append(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function escapeCsv(value: string | number): string {
  let text = String(value)
  if (typeof value === 'string' && /^[\s]*[=+\-@]/.test(text)) {
    text = `'${text}`
  }
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text
}

function AccountPage({
  mode,
  onBack,
  onLogin,
  onAccountCreated,
  signupConfirmation,
  onAcknowledgeRecoveryCode,
  onViewTerms,
}: {
  mode: 'login' | 'signup'
  onBack: () => void
  onLogin: (account: Pick<LocalAccount, 'name' | 'email'>, saveNotice?: string) => void
  onAccountCreated: (confirmation: SignupConfirmation) => void
  signupConfirmation: SignupConfirmation | null
  onAcknowledgeRecoveryCode: () => void
  onViewTerms: () => void
}) {
  const [notice, setNotice] = useState('')
  const [noticeIsSuccess, setNoticeIsSuccess] = useState(false)
  const [noticeIsDismissing, setNoticeIsDismissing] = useState(false)
  const [noticeSequence, setNoticeSequence] = useState(0)
  const [recoveryMode, setRecoveryMode] = useState(false)
  const [isLoggingIn, setIsLoggingIn] = useState(false)
  const [recoveryCodeError, setRecoveryCodeError] = useState('')
  const [isCopyingRecoveryCode, setIsCopyingRecoveryCode] = useState(false)
  const [isDismissingRecoveryCode, setIsDismissingRecoveryCode] = useState(false)
  const [recoveryCodeCopied, setRecoveryCodeCopied] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [showConfirmPassword, setShowConfirmPassword] = useState(false)
  const isSignup = mode === 'signup'
  const [rememberMe, setRememberMe] = useState(() => !isSignup && Boolean(readLastLoginEmail()))
  const [name, setName] = useState('')
  const [email, setEmail] = useState(() => {
    if (isSignup) return ''
    return signupConfirmation?.email ?? readLastLoginEmail()
  })
  const [challenge] = useState(() => {
    const first = Math.floor(Math.random() * 8) + 2
    const second = Math.floor(Math.random() * 8) + 2
    return { first, second }
  })

  useEffect(() => {
    if (!notice) return

    setNoticeIsDismissing(false)
    const fadeTimeoutId = window.setTimeout(() => setNoticeIsDismissing(true), 4500)
    const dismissTimeoutId = window.setTimeout(() => {
      setNotice((currentNotice) => currentNotice === notice ? '' : currentNotice)
    }, 5000)
    return () => {
      window.clearTimeout(fadeTimeoutId)
      window.clearTimeout(dismissTimeoutId)
    }
  }, [notice, noticeSequence])

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (isLoggingIn) return

    setNoticeSequence((sequence) => sequence + 1)
    setNoticeIsDismissing(false)
    setNotice('')
    setNoticeIsSuccess(false)
    if (signupConfirmation && !isSignup) {
      setNotice('Kopyahin o i-screenshot muna ang recovery code bago mag-login.')
      return
    }

    const formData = new FormData(event.currentTarget)
    const email = String(formData.get('email')).trim().toLowerCase()
    const password = String(formData.get('password'))
    const confirmPassword = String(formData.get('confirm-password') ?? '')
    if (
      password.length > 10 ||
      ((isSignup || recoveryMode) && confirmPassword.length > 10)
    ) {
      setNotice('Hanggang 10 character lang ang puwedeng ilagay sa password.')
      return
    }

    if (!isGmailAddress(email)) {
      setNotice(invalidGmailNotice)
      return
    }

    if (!isSignup && !recoveryMode && email) {
      if (rememberMe) saveLastLoginEmail(email)
      else clearLastLoginEmail()
    }

    try {
      const accounts = readLocalAccounts()

      if (isSignup) {
        const name = String(formData.get('name')).trim()
        if (!/^[\p{L}\p{M} .'-]+$/u.test(name)) {
          setNotice('Pangalan lang ang ilagay. Bawal ang numero at special character maliban sa tuldok, gitling, o apostrophe.')
          return
        }

        const answer = Number(formData.get('human-check'))
        if (answer !== challenge.first + challenge.second) {
          setNotice('Hindi tama ang sagot sa human check. Subukan ulit.')
          return
        }

        if (password !== formData.get('confirm-password')) {
          setNotice('Hindi magkapareho ang password at kumpirmasyon nito.')
          return
        }

        if (accounts.some((account) => account.email === email)) {
          setNotice('May account na gamit ang email na ito sa browser na ito.')
          return
        }

        const salt = crypto.getRandomValues(new Uint8Array(16))
        const recoveryCodeBytes = crypto.getRandomValues(new Uint8Array(12))
        const generatedRecoveryCode = toHex(recoveryCodeBytes).match(/.{4}/g)?.join('-').toUpperCase()
        if (!generatedRecoveryCode) {
          throw new Error('Hindi nakagawa ng recovery code. Pakisubukan ulit.')
        }
        const recoverySalt = crypto.getRandomValues(new Uint8Array(16))
        const account: LocalAccount = {
          name,
          email,
          salt: toHex(salt),
          passwordHash: await hashPassword(password, salt),
          recoverySalt: toHex(recoverySalt),
          recoveryHash: await hashPassword(normalizeRecoveryCode(generatedRecoveryCode), recoverySalt),
        }

        localStorage.setItem(accountsStorageKey, JSON.stringify([...accounts, account]))
        onAccountCreated({ email, recoveryCode: generatedRecoveryCode })
        return
      }

      const account = accounts.find((savedAccount) => savedAccount.email === email)
      if (!account) {
        setNotice('Walang local account para sa email na ito sa browser na ito.')
        return
      }

      if (recoveryMode) {
        if (!account.recoverySalt || !account.recoveryHash) {
          setNotice('Walang recovery code ang account na ito. Kung wala ang password, hindi ito mare-reset.')
          return
        }

        if (password !== formData.get('confirm-password')) {
          setNotice('Hindi magkapareho ang bagong password at kumpirmasyon nito.')
          return
        }

        const recoverySalt = Uint8Array.from(
          account.recoverySalt.match(/.{2}/g) ?? [],
          (byte) => Number.parseInt(byte, 16),
        )
        if (
          recoverySalt.length !== 16 ||
          !/^[a-f\d]{64}$/i.test(account.recoveryHash)
        ) {
          throw new Error('Hindi mabasa ang recovery data ng account na ito.')
        }

        const submittedRecoveryCode = normalizeRecoveryCode(String(formData.get('recovery-code')))
        const submittedRecoveryHash = await hashPassword(submittedRecoveryCode, recoverySalt)
        if (submittedRecoveryHash !== account.recoveryHash) {
          setNotice('Hindi tama ang recovery code.')
          return
        }

        const newSalt = crypto.getRandomValues(new Uint8Array(16))
        const updatedAccount: LocalAccount = {
          ...account,
          salt: toHex(newSalt),
          passwordHash: await hashPassword(password, newSalt),
        }
        localStorage.setItem(
          accountsStorageKey,
          JSON.stringify(accounts.map((savedAccount) => savedAccount.email === email ? updatedAccount : savedAccount)),
        )
        setRecoveryMode(false)
        setNoticeIsSuccess(true)
        setNotice('Na-reset na ang password. Maaari ka nang mag-log in gamit ang bago mong password.')
        return
      }

      const salt = Uint8Array.from(
        account.salt.match(/.{2}/g) ?? [],
        (byte) => Number.parseInt(byte, 16),
      )
      if (salt.length !== 16 || !/^[a-f\d]{64}$/i.test(account.passwordHash)) {
        throw new Error('Hindi mabasa ang password data ng account na ito.')
      }

      setIsLoggingIn(true)
      const [submittedPasswordHash] = await Promise.all([
        hashPassword(password, salt),
        new Promise<void>((resolve) => window.setTimeout(resolve, 2000)),
      ])
      if (submittedPasswordHash !== account.passwordHash) {
        setNotice('Mali ang password. Pakisubukan ulit.')
        return
      }

      let saveNotice: string | undefined = rememberMe
        ? undefined
        : 'Hindi mase-save ang password dahil hindi naka-check ang “Tandaan ako.”'
      if (rememberMe) {
        try {
          if (!await savePasswordWithBrowser(account.email, password, account.name)) {
            console.warn('Hindi tinanggap o hindi sinusuportahan ng browser ang pag-save ng password.')
          }
        } catch (error) {
          console.error('Hindi na-save ng browser ang password:', error)
        }
      }

      onLogin({ name: account.name, email: account.email }, saveNotice)
    } catch (error) {
      console.error('Hindi nakumpleto ang local account operation:', error)
      setNotice(
        error instanceof Error
          ? error.message
          : 'Hindi nakumpleto ang operasyon. Subukan ulit sa browser na ito.',
      )
    } finally {
      setIsLoggingIn(false)
    }
  }

  async function copyRecoveryCode() {
    if (!signupConfirmation || isCopyingRecoveryCode || isDismissingRecoveryCode) return

    setRecoveryCodeError('')
    setIsCopyingRecoveryCode(true)
    try {
      if (!navigator.clipboard?.writeText) {
        throw new Error('Hindi available ang clipboard sa browser na ito. I-screenshot ang recovery code para makapagpatuloy.')
      }

      await navigator.clipboard.writeText(signupConfirmation.recoveryCode)
      setRecoveryCodeCopied(true)
      dismissRecoveryCodeAfterTransition()
    } catch (error) {
      console.error('Hindi nakopya ang recovery code:', error)
      setRecoveryCodeError(
        error instanceof Error
          ? error.message
          : 'Hindi nakopya ang recovery code. I-screenshot ito o subukan ulit.',
      )
    } finally {
      setIsCopyingRecoveryCode(false)
    }
  }

  function dismissRecoveryCodeAfterTransition() {
    if (isDismissingRecoveryCode) return
    setIsDismissingRecoveryCode(true)
    window.setTimeout(onAcknowledgeRecoveryCode, 320)
  }

  return (
    <main className="login-page">
      <header className="login-header page-width">
        <button className="back-button" type="button" onClick={onBack}>
          <Icon name="arrow-left" /> Bumalik
        </button>
      </header>
      <section className="login-layout page-width">
        <div className={`login-aside${isSignup ? ' signup-aside' : ''}`}>
          <span className="eyebrow">
            <span className="eyebrow-dot" />
            Mabuti at malinaw na usapan
          </span>
          <h1>
            {isSignup ? (
              <>Simulan ang<br /><span>maayos na pagtatala.</span></>
            ) : (
              <>Maligayang<br /><span>pagbabalik.</span></>
            )}
          </h1>
          <p>
            {isSignup
              ? 'Gumawa ng account para mas madaling ayusin at tingnan ang iyong mga tala.'
              : 'Ayusin ang mga tala at tingnan agad kung nasaan na ang bawat pautang.'}
          </p>
          <div className="login-quote">
            <span className="quote-mark" aria-hidden="true">“</span>
            <p>Malinaw ang tala, panatag ang samahan.</p>
            <span>— KachingPH</span>
          </div>
        </div>

        <div className={`login-card${isSignup ? ' signup-card' : ''}`}>
          <div className="login-card-icon" aria-hidden="true">
            <svg viewBox="0 0 32 32" fill="none">
              <rect x="5.5" y="13" width="21" height="15" rx="4" stroke="currentColor" strokeWidth="1.8" />
              <path d="M10 13V9a6 6 0 0 1 12 0v4" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
              <circle cx="16" cy="20" r="1.5" fill="currentColor" />
            </svg>
          </div>
          <h2>{isSignup ? 'Gumawa ng account' : recoveryMode ? 'I-reset ang password' : 'Mag-log in'}</h2>
          <p className="login-subtitle">
            {isSignup
              ? 'Ilagay ang detalye para makapagsimula.'
              : recoveryMode
                ? 'Ilagay ang recovery code para gumawa ng bagong password.'
                : 'Ilagay ang detalye ng iyong account.'}
          </p>

          {!isSignup && signupConfirmation && (
            <div className={`signup-success-panel${isDismissingRecoveryCode ? ' is-dismissing' : ''}`} role="status">
              <div className="signup-success-heading">
                <span className="signup-success-check" aria-hidden="true">
                  <svg viewBox="0 0 20 20" fill="none">
                    <path d="m5 10 3.2 3.2L15.5 6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </span>
                <strong>Matagumpay ang paggawa ng account!</strong>
              </div>
              <p>Nagawa na ang account para sa {signupConfirmation.email}.</p>
              <p className="recovery-code-reminder">
                Bago makapag-log in, kopyahin muna ang recovery code o i-screenshot ito at itago sa ligtas na lugar.
              </p>
              <strong className="recovery-code-title">Recovery code mo</strong>
              <code>{signupConfirmation.recoveryCode}</code>
              <p className="recovery-code-help">
                Gagamitin eto para sa pag-reset ng iyong password.
              </p>
              {recoveryCodeError && <p className="recovery-code-error" role="alert">{recoveryCodeError}</p>}
              <button
                className="button button-dark button-small recovery-code-copy"
                type="button"
                disabled={isCopyingRecoveryCode || isDismissingRecoveryCode}
                onClick={copyRecoveryCode}
              >
                {isCopyingRecoveryCode
                  ? 'Kinokopya...'
                  : recoveryCodeCopied
                    ? 'Nakopya!'
                    : 'Kopyahin ang recovery code'}
              </button>
              <button
                className="recovery-code-dismiss"
                type="button"
                disabled={isDismissingRecoveryCode}
                onClick={dismissRecoveryCodeAfterTransition}
              >
                Na-screenshot ko na, magpatuloy
              </button>
            </div>
          )}

          <form className="login-form" onSubmit={handleSubmit}>
            {isSignup && (
              <>
                <label htmlFor="name">Buong pangalan</label>
                <input
                  id="name"
                  name="name"
                  type="text"
                  autoComplete="name"
                  placeholder="Ilagay ang pangalan"
                  maxLength={25}
                  title="Pangalan lang ang ilagay; bawal ang numero."
                  value={name}
                  onChange={(event) => setName(event.currentTarget.value.replace(/[^\p{L}\p{M} .'\u2019-]/gu, ''))}
                  required
                />
              </>
            )}
            <label htmlFor="email">Email address</label>
            <input
              id="email"
              name="email"
              type="email"
              autoComplete="email"
              placeholder="hal. maria@gmail.com"
              onBlur={(event) => {
                const normalizedEmail = event.currentTarget.value.trim().toLowerCase()
                setEmail(normalizedEmail)
                if (!isSignup && !recoveryMode && isGmailAddress(normalizedEmail)) {
                  if (rememberMe) saveLastLoginEmail(normalizedEmail)
                  else clearLastLoginEmail()
                }
              }}
              value={email}
              onChange={(event) => setEmail(event.currentTarget.value)}
              required
            />
            {recoveryMode && (
              <>
                <label htmlFor="recovery-code">Recovery code</label>
                <input id="recovery-code" name="recovery-code" type="text" autoComplete="off" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" required />
              </>
            )}
            <div className="password-label">
              <label htmlFor="password">{recoveryMode ? 'Bagong password' : 'Password'}</label>
            </div>
            <div className="password-input-wrap">
              <input
                key={recoveryMode ? 'recovery-password' : 'account-password'}
                id="password"
                name="password"
                type={showPassword ? 'text' : 'password'}
                className={recoveryMode ? 'recovery-password-input' : undefined}
                autoComplete={recoveryMode ? 'off' : isSignup ? 'new-password' : 'current-password'}
                placeholder={recoveryMode ? 'Bagong password (hanggang 10 character)' : 'Password (hanggang 10 character)'}
                maxLength={10}
                required
              />
              <button
                className="password-visibility-toggle"
                type="button"
                aria-label={showPassword ? 'Itago ang password' : 'Ipakita ang password'}
                aria-pressed={showPassword}
                onClick={() => setShowPassword((visible) => !visible)}
              >
                <Icon name={showPassword ? 'eye-off' : 'eye'} />
              </button>
            </div>
            {!isSignup && !recoveryMode && !signupConfirmation && (
              <div className="login-options">
                <label className="remember-me" htmlFor="remember-me">
                  <input
                    id="remember-me"
                    name="remember-me"
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(event) => {
                      const shouldRemember = event.currentTarget.checked
                      setRememberMe(shouldRemember)
                      if (shouldRemember && isGmailAddress(email.trim())) {
                        saveLastLoginEmail(email.trim().toLowerCase())
                      } else if (!shouldRemember) {
                        clearLastLoginEmail()
                      }
                    }}
                  />
                  <span>Tandaan ako</span>
                </label>
                <button type="button" className="forgot-button" onClick={(event) => {
                  const emailInput = event.currentTarget.form?.elements.namedItem('email')
                  if (emailInput instanceof HTMLInputElement) {
                    const normalizedEmail = emailInput.value.trim().toLowerCase()
                    setEmail(normalizedEmail)
                    if (isGmailAddress(normalizedEmail) && rememberMe) saveLastLoginEmail(normalizedEmail)
                    else if (!rememberMe) clearLastLoginEmail()
                  }
                  const passwordInput = event.currentTarget.form?.elements.namedItem('password')
                  if (passwordInput instanceof HTMLInputElement) passwordInput.value = ''
                  setRecoveryMode(true)
                  setNotice('')
                  setNoticeIsSuccess(false)
                }}>
                  Nakalimutan?
                </button>
              </div>
            )}
            {recoveryMode && (
              <>
                <label htmlFor="confirm-password">Kumpirmahin ang bagong password</label>
                <div className="password-input-wrap">
                  <input
                    id="confirm-password"
                    name="confirm-password"
                    type={showConfirmPassword ? 'text' : 'password'}
                    className="recovery-password-input"
                    autoComplete="off"
                    placeholder="Kumpirmahin (hanggang 10 character)"
                    maxLength={10}
                    required
                  />
                  <button
                    className="password-visibility-toggle"
                    type="button"
                    aria-label={showConfirmPassword ? 'Itago ang kumpirmasyon ng password' : 'Ipakita ang kumpirmasyon ng password'}
                    aria-pressed={showConfirmPassword}
                    onClick={() => setShowConfirmPassword((visible) => !visible)}
                  >
                    <Icon name={showConfirmPassword ? 'eye-off' : 'eye'} />
                  </button>
                </div>
              </>
            )}
            {isSignup && (
              <>
                <label htmlFor="confirm-password">Kumpirmahin ang password</label>
                <div className="password-input-wrap">
                  <input
                    id="confirm-password"
                    name="confirm-password"
                    type={showConfirmPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    placeholder="Kumpirmahin (hanggang 10 character)"
                    maxLength={10}
                    required
                  />
                  <button
                    className="password-visibility-toggle"
                    type="button"
                    aria-label={showConfirmPassword ? 'Itago ang kumpirmasyon ng password' : 'Ipakita ang kumpirmasyon ng password'}
                    aria-pressed={showConfirmPassword}
                    onClick={() => setShowConfirmPassword((visible) => !visible)}
                  >
                    <Icon name={showConfirmPassword ? 'eye-off' : 'eye'} />
                  </button>
                </div>
                <label htmlFor="human-check">
                  Human check: Magkano ang {challenge.first} + {challenge.second}?
                </label>
                <input id="human-check" name="human-check" type="number" inputMode="numeric" placeholder="Ilagay ang sagot" required />
              </>
            )}
            <button
              className="button button-dark login-submit"
              type="submit"
              disabled={isLoggingIn || Boolean(signupConfirmation && !isSignup)}
            >
              {isSignup ? 'Gumawa ng account' : recoveryMode ? 'I-reset ang password' : 'Mag-log in'} <Icon name="arrow-right" />
            </button>
            {recoveryMode && (
              <button
                className="forgot-button recovery-cancel"
                type="button"
                onClick={() => {
                  setRecoveryMode(false)
                  setNotice('')
                }}
              >
                Bumalik sa pag-log in
              </button>
            )}
          </form>

          <div className="form-notice-slot">
            {notice && (
              <p
                className={`form-notice${noticeIsSuccess ? ' form-notice-success' : ''}${noticeIsDismissing ? ' is-dismissing' : ''}`}
                role="status"
              >
                {notice}
              </p>
            )}
          </div>

          <div className="local-data-note">
            <span><Icon name="shield-check" /></span>
            <p>
              <strong>Pribado ang iyong data.</strong>
              <br />
              Nasa browser na ito ang data mo. Hindi ito ipinapadala sa backend o sini-sync sa ibang device.
            </p>
          </div>
        </div>
      </section>
      <footer className="login-footer page-width">
        <span>© 2026 KachingPH</span>
        <button className="terms-link" type="button" onClick={onViewTerms}>Mga Tuntunin at Kundisyon</button>
      </footer>
      {isLoggingIn && (
        <div className="login-loading-overlay" role="status" aria-live="polite">
          <div className="login-loading-content">
            <span className="login-loading-spinner" aria-hidden="true" />
            <strong>Nagla-log in...</strong>
            <span>Sandali lang habang vine-verify ang account mo.</span>
          </div>
        </div>
      )}
    </main>
  )
}

function TermsDialog({ onClose }: { onClose: () => void }) {
  return (
    <div className="terms-backdrop" onClick={onClose}>
      <section
        className="terms-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="terms-title"
        onClick={(event) => event.stopPropagation()}
      >
        <button className="terms-close" type="button" onClick={onClose} aria-label="Isara ang mga tuntunin" autoFocus>
          ×
        </button>
        <span className="eyebrow"><span className="eyebrow-dot" /> KachingPH</span>
        <h2 id="terms-title">Mga Tuntunin at Kundisyon</h2>
        <div className="terms-content">
          <section>
            <h3>1. Paggamit ng KachingPH</h3>
            <p>Ang KachingPH ay kasangkapan para magtala at sumubaybay ng pautang, bayad, takdang petsa, contact details, at mga tala. Ikaw ang responsable sa katumpakan at pagiging napapanahon ng impormasyong inilalagay mo.</p>
          </section>
          <section>
            <h3>2. Impormasyong iniimbak at kung saan ito naka-save</h3>
            <p>Sa kasalukuyang bersyon, sa browser storage ng device mo iniimbak ang account information at mga tala ng pautang. Kabilang dito ang pangalan at email ng account, pangalan ng taong umutang, halaga at petsa ng pautang at bayad, numero ng telepono, Facebook/Messenger link, at mga tala na inilagay mo. Hindi nag-a-upload o nagsi-sync ang mga feature na ito ng mga tala sa KachingPH account server. Maaaring magbago ito sa susunod na bersyon.</p>
            <p>Hindi awtomatikong nagsi-sync o nagba-backup ang data sa ibang browser o device. Kapag nag-clear ka ng browser data, nag-uninstall o nag-reset ng browser, o nawala/nasira ang device, maaaring hindi na ma-access o tuluyang mawala ang mga tala. Ang sinumang may access sa naka-unlock na device o browser profile mo ay maaari ring makakita ng lokal na data.</p>
            <p>Ang password at recovery code ay iniimbak bilang salted hash, hindi bilang plain text. Hindi ito nangangahulugang naka-encrypt ang lahat ng account at loan data. Kapag pinili mo ang “Tandaan ako,” maaaring hilingin sa password manager ng browser na mag-save ng password; hiwalay itong serbisyo at saklaw ng mga setting nito.</p>
          </section>
          <section>
            <h3>3. Pag-download at paghawak ng kopya</h3>
            <p>Maaari kang mag-download ng CSV file na mabubuksan sa Excel o Google Sheets, at ng PDF na ulat. Maaaring laman ng mga ito ang pangalan, halaga, bayad, takdang petsa, contact information, at tala na inilagay mo. Ang mga file ay dina-download sa device mo; ikaw ang responsable sa pag-iingat, pag-iimbak, at pagbabahagi ng mga ito. Huwag magbahagi sa taong hindi dapat makakita ng impormasyong pinansyal o contact.</p>
            <p>Ang CSV at PDF ay mga ulat, hindi awtomatikong backup na maibabalik sa app. Maaaring walang hiwalay na detalye ng bawat hulog ang mga lumang bayad na naitala bago nagkaroon ng payment history; lalabas lamang ang mga iyon sa kabuuang bayad.</p>
          </section>
          <section>
            <h3>4. Seguridad at recovery code</h3>
            <p>Panatilihing pribado ang password at recovery code. Gamitin ang recovery code para i-reset ang password kung kailangan, at itago ito sa ligtas na lugar na hiwalay sa device kung maaari. Hindi maibabalik ng developer ang password o mga lokal na tala kapag nawala ang recovery code o hindi na ma-access ang browser storage.</p>
          </section>
          <section>
            <h3>5. Contact information at pakikipag-ugnayan</h3>
            <p>Maglagay lamang ng phone number o Facebook/Messenger link kung may pahintulot at lehitimong dahilan kang itala ito. Ikaw ang responsable sa paggamit at pagprotekta sa contact information. Ang app ay hindi awtomatikong tumatawag, nagte-text, o nagpapadala ng mensahe at hindi rin nagpapadala ng paalala sa due date.</p>
          </section>
          <section>
            <h3>6. Katumpakan at limitasyon</h3>
            <p>Suriin ang bawat tala at bayad, lalo na matapos mag-edit o mag-download ng ulat. Ang KachingPH ay tagapagtala lamang at hindi nagbibigay ng legal, pinansyal, o propesyonal na payo. Hindi nito pinapalitan ang kasunduan, resibo, o iba pang dokumentong maaaring kailanganin; ang legal na bisa ng anumang tala ay nakadepende sa naaangkop na batas at mga pangyayari.</p>
          </section>
          <section>
            <h3>7. Developer</h3>
            <p>Developer: Christian Achera<br />PHINMA University of Pangasinan</p>
            <p className="terms-disclaimer">Ang pagbanggit sa unibersidad ay nagpapakilala lamang sa developer at hindi nangangahulugang ineendorso o pinamamahalaan ng paaralan ang app.</p>
          </section>
        </div>
        <button className="button button-dark terms-done" type="button" onClick={onClose}>Nauunawaan ko</button>
      </section>
    </div>
  )
}

function App() {
  const [page, setPage] = useState<Page>('landing')
  const [signupConfirmation, setSignupConfirmation] = useState<SignupConfirmation | null>(null)
  const [loggedInAccount, setLoggedInAccount] = useState<Pick<LocalAccount, 'name' | 'email'> | null>(null)
  const [loginSaveNotice, setLoginSaveNotice] = useState('')
  const [termsOpen, setTermsOpen] = useState(false)

  if (page === 'landing') {
    return (
      <div className="app-shell" data-theme="dark">
        <LandingPage
          onLogin={() => setPage('login')}
          onSignup={() => setPage('signup')}
          onViewTerms={() => setTermsOpen(true)}
        />
        {termsOpen && <TermsDialog onClose={() => setTermsOpen(false)} />}
      </div>
    )
  }

  if (page === 'dashboard' && loggedInAccount) {
    return (
      <div className="app-shell" data-theme="dark">
        <DashboardPage
          account={loggedInAccount}
          loginSaveNotice={loginSaveNotice}
          onLogout={() => {
            setLoggedInAccount(null)
            setLoginSaveNotice('')
            setPage('landing')
          }}
        />
        {termsOpen && <TermsDialog onClose={() => setTermsOpen(false)} />}
      </div>
    )
  }

  return (
    <div className="app-shell" data-theme="dark">
      <AccountPage
        mode={page === 'signup' ? 'signup' : 'login'}
        onBack={() => setPage('landing')}
        onLogin={(account, saveNotice) => {
          setLoggedInAccount(account)
          setLoginSaveNotice(saveNotice ?? '')
          setSignupConfirmation(null)
          setPage('dashboard')
        }}
        onAccountCreated={(confirmation) => {
          setSignupConfirmation(confirmation)
          setPage('login')
        }}
        signupConfirmation={page === 'login' ? signupConfirmation : null}
        onAcknowledgeRecoveryCode={() => setSignupConfirmation(null)}
        onViewTerms={() => setTermsOpen(true)}
      />
      {termsOpen && <TermsDialog onClose={() => setTermsOpen(false)} />}
    </div>
  )
}

export default App
