import type { NavKey } from '../layout/Sidebar';
import type { FemmeSpriteKey } from './FemmeSpritePlayer';

export interface TutorialStep {
  id: string;
  targetSelector: string | null;
  ensureSidebarOpen?: boolean;
  navigateTo?: NavKey;
  allowClickTarget?: boolean;
  spriteKey: FemmeSpriteKey;
  idleKey: FemmeSpriteKey;
  titleId: string;
  titleEn: string;
  dialogueId: string;
  dialogueEn: string;
  whatId: string;
  whatEn: string;
  whyId: string;
  whyEn: string;
  howId: string;
  howEn: string;
  actionHintId?: string;
  actionHintEn?: string;
}

export interface QuizQuestion {
  id: string;
  promptId: string;
  promptEn: string;
  options: Array<{ labelId: string; labelEn: string }>;
  correctIndex: number;
  explainId: string;
  explainEn: string;
  correctSprite: FemmeSpriteKey;
  wrongSprite: FemmeSpriteKey;
}

export function getTutorialSteps(isAdmin: boolean): TutorialStep[] {
  const steps: TutorialStep[] = [
    {
      id: 'welcome',
      targetSelector: null,
      spriteKey: 'act_bow',
      idleKey: 'idle_happy',
      titleId: 'Halo! Aku Femme, Pemandu Mecoptera',
      titleEn: 'Hi! I am Femme, Your Mecoptera Guide',
      dialogueId:
        'Santai saja — aku tunjukkan alur kerja inti Mecoptera langsung di layar asli. Tur ini 100% aman, tidak mengirim atau mengubah data apa pun.',
      dialogueEn:
        'Relax — I will walk you through Mecoptera right on the live screen. This tour is 100% read-only and never submits or alters real data.',
      whatId: 'Ruang kerja tunggal untuk mengubah alert menjadi laporan insiden.',
      whatEn: 'One workspace that turns raw alerts into incident reports.',
      whyId: 'Cepat, terkendali lewat Approval, dan semua riwayat terlacak rapi.',
      whyEn: 'Fast, controlled through Approval, and fully traceable.',
      howId: 'Klik Lanjut atau tekan panah kanan; Esc kapan saja untuk keluar.',
      howEn: 'Click Next or press Right Arrow; hit Esc anytime to exit.',
    },
    {
      id: 'topbar',
      targetSelector: '[data-tour="topbar-controls"]',
      spriteKey: 'act_suggest',
      idleKey: 'idle_happy',
      titleId: 'Topbar: Workspace & Pintasan Cepat',
      titleEn: 'Topbar: Workspace & Quick Shortcuts',
      dialogueId:
        'Di kanan atas ada sakelar workspace (ASOC, SOC, POC), tombol pencarian cepat Ctrl+K, pilihan bahasa ID/EN, dan mode Terang/Gelap.',
      dialogueEn:
        'Top right holds the workspace switch (ASOC, SOC, POC), Ctrl+K quick search, ID/EN language toggle, and Light/Dark theme.',
      whatId: 'Kontrol konteks kerja & tampilan personal tiap pengguna.',
      whatEn: 'Active workspace context and personal display controls.',
      whyId: 'Mencegah salah lingkungan kerja saat menangani kasus berbeda.',
      whyEn: 'Prevents mixing workspaces while handling separate cases.',
      howId: 'Ganti ASOC/SOC/POC di sini, atau tekan Ctrl+K untuk lompat menu & cari IP.',
      howEn: 'Switch ASOC/SOC/POC here, or press Ctrl+K to jump menus and look up IPs.',
    },
    {
      id: 'dedup-bento',
      targetSelector: '[data-tour="nav-dedup"]',
      ensureSidebarOpen: true,
      navigateTo: 'dedup',
      allowClickTarget: true,
      spriteKey: 'act_gasp',
      idleKey: 'idle_curious',
      titleId: 'Deduplication: Bento 6 Blok & Filter',
      titleEn: 'Deduplication: 6 Bento Blocks & Filters',
      dialogueId:
        'Ratusan atau ribuan alert kembar langsung diringkas jadi 6 blok prioritas simetris! Saring cepat pakai Tenant, Rule Level (Low–Crit), Filter Field, atau Rentang Waktu WIB.',
      dialogueEn:
        'Hundreds or thousands of duplicate alerts collapse into 6 symmetric priority blocks! Narrow them fast with Tenant, Rule Level (Low–Crit), Field Filters, or WIB Date Range.',
      whatId: 'Papan 6 blok kategori hasil deduplikasi alert beserta rasio pengurangan noise.',
      whatEn: '6-block category overview of deduplicated alerts with noise reduction ratios.',
      whyId: 'Memangkas alert berulang supaya kamu langsung fokus ke ancaman paling penting.',
      whyEn: 'Cuts repetitive noise so you focus straight on high-priority threats.',
      howId: 'Gunakan Filter Field (Rule Level / ID / Actor / Host) & Rentang WIB untuk menyaring.',
      howEn: 'Use Field Filters (Rule Level / ID / Actor / Host) and WIB Date Range to narrow results.',
      actionHintId: 'Klik menu Deduplication yang disorot atau tekan Lanjut.',
      actionHintEn: 'Click the highlighted Deduplication item or press Next.',
    },
    {
      id: 'dedup-split',
      targetSelector: '[data-tour="dedup-bento"]',
      navigateTo: 'dedup',
      spriteKey: 'act_suggest',
      idleKey: 'idle_happy',
      titleId: 'Deduplication: Split-View, Raw JSON & Masuk Form',
      titleEn: 'Deduplication: Split-View, Raw JSON & Load to Form',
      dialogueId:
        'Klik blok mana saja untuk masuk Split-View: daftar cluster di kiri, Ringkasan forensik & Raw JSON di kanan. Pilih satu atau banyak cluster lalu klik Masuk Form untuk dicek di Antrian!',
      dialogueEn:
        'Click any block to enter Split-View: cluster list on the left, forensic Summary & Raw JSON on the right. Select one or many clusters and click Load to Form to review them in Queue!',
      whatId: 'Mode triage berdampingan dengan sampel event aktual & viewer JSON ringan.',
      whatEn: 'Side-by-side triage view with live event samples and lightweight JSON viewer.',
      whyId: 'Analis bisa verifikasi isi alert dulu sebelum masuk ke Form Antrian (aman tanpa salah kirim).',
      whyEn: 'Lets analysts verify alert details before loading into the Queue Form safely.',
      howId: 'Klik Buka Blok → pilih cluster → cek Tab Raw JSON → klik Masuk Form atau Salin JSON.',
      howEn: 'Click Open Block → pick a cluster → inspect Raw JSON → click Load to Form or Copy JSON.',
      actionHintId: 'Kamu bisa mencoba klik blok di area yang disorot atau tekan Lanjut.',
      actionHintEn: 'Click any block inside the highlight or press Next.',
    },
    {
      id: 'queue',
      targetSelector: '[data-tour="nav-queue"]',
      ensureSidebarOpen: true,
      navigateTo: 'queue',
      allowClickTarget: true,
      spriteKey: 'act_suggest',
      idleKey: 'idle_bounce',
      titleId: 'Antrian & Penyusunan Laporan',
      titleEn: 'Queue & Report Generation',
      dialogueId:
        'Semua batch alert yang kamu kirim akan mengantre dan diproses otomatis di sini sampai draf laporan siap ditinjau.',
      dialogueEn:
        'Every alert batch you submit queues up and processes automatically here until the draft report is ready to review.',
      whatId: 'Pusat submit batch alert dan pemantau status proses.',
      whatEn: 'Batch alert intake and live processing status board.',
      whyId: 'Progres tiap langkah terlihat jelas dan aman jika perlu retry.',
      whyEn: 'Every step status stays visible and safe to retry if needed.',
      howId: 'Tempel alert atau pakai hasil dari Deduplication, lalu pantau sampai masuk Approval.',
      howEn: 'Paste alerts or promote from Deduplication, then watch until it enters Approval.',
      actionHintId: 'Klik menu Antrian yang disorot atau tekan Lanjut.',
      actionHintEn: 'Click the highlighted Queue item or press Next.',
    },
    {
      id: 'approvals',
      targetSelector: '[data-tour="nav-approvals"]',
      ensureSidebarOpen: true,
      navigateTo: 'approvals',
      allowClickTarget: true,
      spriteKey: 'act_suggest_smug',
      idleKey: 'idle_happy',
      titleId: 'Gerbang Approval & Library Saran',
      titleEn: 'Approval Gate & Recommendation Library',
      dialogueId:
        'Ini pos pemeriksaan wajib sebelum laporan keluar! Kamu bisa baca pratinjau PDF, tambah blok dari Library Saran, revisi, lalu Setujui.',
      dialogueEn:
        'This is the mandatory checkpoint before any report goes out! Preview the PDF, insert Library blocks, revise, and Approve.',
      whatId: 'Pusat tinjauan laporan dengan hitungan mundur SLA.',
      whatEn: 'Report review desk with live SLA countdown timers.',
      whyId: 'Memastikan akurasi laporan sebelum sampai ke penerima.',
      whyEn: 'Guarantees report accuracy before reaching recipients.',
      howId: 'Periksa isi, sisipkan rekomendasi dari Library Saran, lalu klik Setujui atau Tolak.',
      howEn: 'Check details, insert blocks from Recommendation Library, then Approve or Reject.',
      actionHintId: 'Klik menu Approval yang disorot atau tekan Lanjut.',
      actionHintEn: 'Click the highlighted Approval item or press Next.',
    },
    {
      id: 'email',
      targetSelector: '[data-tour="nav-email"]',
      ensureSidebarOpen: true,
      navigateTo: 'email',
      allowClickTarget: true,
      spriteKey: 'act_cheers',
      idleKey: 'idle_happy',
      titleId: 'Distribusi & Kirim Email',
      titleEn: 'Distribution & Send Email',
      dialogueId:
        'Setelah disetujui, laporan otomatis dikirim. Kalau ada penerima tambahan atau perlu kirim ulang PDF, langsung atur di Kirim Email!',
      dialogueEn:
        'Once approved, reports ship automatically. Need an extra recipient or a PDF resend? Handle it right in Send Email!',
      whatId: 'Pengiriman ulang dan penerusan laporan PDF secara terkendali.',
      whatEn: 'Controlled resend and forwarding of finished PDF reports.',
      whyId: 'Semua pengiriman tercatat jelas sehingga tidak ada yang terlewat.',
      whyEn: 'Every dispatch is logged clearly so nothing slips through.',
      howId: 'Pilih laporan dari Riwayat/Approval, tentukan penerima, lalu kirim.',
      howEn: 'Pick a report from History/Approval, set recipients, and send.',
      actionHintId: 'Klik menu Kirim Email yang disorot atau tekan Lanjut.',
      actionHintEn: 'Click the highlighted Send Email item or press Next.',
    },
    {
      id: 'actors',
      targetSelector: '[data-tour="nav-actors"]',
      ensureSidebarOpen: true,
      navigateTo: 'history',
      allowClickTarget: true,
      spriteKey: 'act_win',
      idleKey: 'idle_smug',
      titleId: 'Riwayat, Cari Actor & Statistik',
      titleEn: 'History, Actor Search & Statistics',
      dialogueId:
        'Laporan selesai masuk ke Riwayat, jejak IP atau subnet /24 bisa dicari di Cari Actor, dan capaian shift tim tampil di Statistik!',
      dialogueEn:
        'Finished reports live in History, attacker IPs or /24 subnets live in Actor Search, and team streaks shine in Statistics!',
      whatId: 'Arsip kasus, pelacakan IP/CIDR, dan metrik performa tim.',
      whatEn: 'Case archive, IP/CIDR lookup, and team performance metrics.',
      whyId: 'Mempercepat investigasi berulang dan evaluasi kerja harian.',
      whyEn: 'Speeds up repeat investigations and daily shift reviews.',
      howId: 'Cari isi laporan di Riwayat, atau ketik alamat IP di Ctrl+K.',
      howEn: 'Search report text in History, or type any IP inside Ctrl+K.',
      actionHintId: 'Klik menu Cari Actor yang disorot atau tekan Lanjut.',
      actionHintEn: 'Click the highlighted Actor Search item or press Next.',
    },
  ];

  if (isAdmin) {
    steps.push({
      id: 'admin-studio',
      targetSelector: '[data-tour="nav-studio"]',
      ensureSidebarOpen: true,
      allowClickTarget: true,
      spriteKey: 'idle_sideeye',
      idleKey: 'idle_smug',
      titleId: 'Khusus Admin: Pipeline Studio & Pengaturan',
      titleEn: 'Admin Only: Pipeline Studio & Settings',
      dialogueId:
        'Sst, ini ruang mesin khusus Admin! Di Pipeline Studio kamu mengatur prompt dan alur proses; di Pengaturan ada tenant, node, dan manajemen akun.',
      dialogueEn:
        'Psst — this is the Admin engine room! Pipeline Studio tunes prompts and stages, while Settings manages tenants, nodes, and accounts.',
      whatId: 'Kontrol alur kerja, template prompt, tenant, dan hak akses.',
      whatEn: 'Controls workflow stages, prompt templates, tenants, and accounts.',
      whyId: 'Terpisah dari menu operasional agar konfigurasi inti tetap aman.',
      whyEn: 'Kept separate from daily ops so core settings stay safe.',
      howId: 'Buka hanya saat perlu mengubah aturan proses atau akun tim.',
      howEn: 'Open only when adjusting process rules or team access.',
      actionHintId: 'Klik Pipeline Studio atau tekan Lanjut.',
      actionHintEn: 'Click Pipeline Studio or press Next.',
    });
  }

  steps.push({
    id: 'about-end',
    targetSelector: '[data-tour="nav-about"]',
    ensureSidebarOpen: true,
    navigateTo: 'about',
    allowClickTarget: true,
    spriteKey: 'act_yes',
    idleKey: 'idle_happy',
    titleId: 'Semua Panduan Ada di Menu Tentang',
    titleEn: 'Revisit Everything in About',
    dialogueId:
      'Kapan pun lupa letak fitur atau mau ulangi tur ini, tinggal klik Tentang di bagian paling bawah Sidebar. Sekarang yuk uji pemahaman dengan quiz 4 soal singkat!',
      dialogueEn:
        'Whenever you need a refresher or want to replay this tour, click About at the very bottom of the Sidebar. Ready for a quick 4-question quiz?',
    whatId: 'Halaman ringkas visual + tombol mulai ulang tutorial.',
    whatEn: 'Visual overview page plus one-click tutorial replay.',
    whyId: 'Onboarding mandiri selalu siap dipakai anggota tim baru.',
    whyEn: 'Self-serve onboarding is always ready for new teammates.',
    howId: 'Pilih Mulai Quiz 4 Soal untuk uji pemahamanmu sekarang.',
    howEn: 'Choose Start 4-Question Quiz to test your grasp right now.',
  });

  return steps;
}

export function getTutorialQuiz(isAdmin: boolean): QuizQuestion[] {
  const q1: QuizQuestion = {
    id: 'q1-dedup',
    promptId: 'Ratusan alert kembar muncul dalam beberapa menit. Menu mana yang paling tepat dibuka dulu untuk meringkas noise?',
    promptEn: 'Hundreds of duplicate alerts arrive within minutes. Which menu should you open first to collapse the noise?',
    options: [
      { labelId: 'Kirim Email', labelEn: 'Send Email' },
      { labelId: 'Deduplication', labelEn: 'Deduplication' },
      { labelId: 'Statistik', labelEn: 'Statistics' },
    ],
    correctIndex: 1,
    explainId: 'Deduplication mengelompokkan alert kembar ke 6 blok kategori agar triase jauh lebih cepat.',
    explainEn: 'Deduplication groups duplicate alerts into 6 category blocks so triage stays fast.',
    correctSprite: 'act_yes_wink',
    wrongSprite: 'act_gasp',
  };

  const q2: QuizQuestion = {
    id: 'q2-approval',
    promptId: 'Draf laporan sudah selesai diproses. Di mana kamu memeriksa isi dan menyisipkan rekomendasi sebelum laporan dikirim?',
    promptEn: 'A draft report has finished processing. Where do you verify its contents and insert recommendations before dispatch?',
    options: [
      { labelId: 'Approval (bersama Library Saran)', labelEn: 'Approval (with Recommendation Library)' },
      { labelId: 'Wazuh Hit', labelEn: 'Wazuh Hit' },
      { labelId: 'Konsol & Health', labelEn: 'Console & Health' },
    ],
    correctIndex: 0,
    explainId: 'Semua laporan wajib melewati Approval — dan blok saran siap pakai tinggal diambil dari Library Saran.',
    explainEn: 'Every report passes through Approval — reusable blocks live in the Recommendation Library.',
    correctSprite: 'act_cheers',
    wrongSprite: 'idle_pout',
  };

  const q3: QuizQuestion = {
    id: 'q3-actor',
    promptId: 'Kamu ingin melihat apakah sebuah IP penyerang atau subnet /24 pernah muncul di kasus sebelumnya. Mana cara tercepat?',
    promptEn: 'You want to check if an attacker IP or /24 subnet appeared in past cases. What is the fastest path?',
    options: [
      { labelId: 'Cari manual di halaman Antrian', labelEn: 'Scroll manually through Queue' },
      { labelId: 'Buka Cari Actor atau ketik IP di Ctrl+K', labelEn: 'Open Actor Search or type the IP in Ctrl+K' },
      { labelId: 'Ubah workspace ke POC', labelEn: 'Switch workspace to POC' },
    ],
    correctIndex: 1,
    explainId: 'Ketik IP/CIDR di Ctrl+K atau buka Cari Actor untuk langsung melihat riwayat lintas kasus.',
    explainEn: 'Type an IP/CIDR into Ctrl+K or open Actor Search to inspect cross-case history immediately.',
    correctSprite: 'act_win',
    wrongSprite: 'idle_curious',
  };

  const q4: QuizQuestion = isAdmin
    ? {
        id: 'q4-admin',
        promptId: 'Sebagai Admin, di mana kamu mengatur prompt proses laporan, preset node, dan konfigurasi tenant?',
        promptEn: 'As an Admin, where do you configure report prompts, node presets, and tenant settings?',
        options: [
          { labelId: 'Pipeline Studio & Pengaturan', labelEn: 'Pipeline Studio & Settings' },
          { labelId: 'Library Saran & Statistik', labelEn: 'Recommendation Library & Statistics' },
          { labelId: 'Riwayat & Approval', labelEn: 'History & Approval' },
        ],
        correctIndex: 0,
        explainId: 'Pipeline Studio menangani alur dan prompt, sedangkan Pengaturan menangani tenant serta akun.',
        explainEn: 'Pipeline Studio manages stages and prompts, while Settings manages tenants and accounts.',
        correctSprite: 'act_cheers_hype',
        wrongSprite: 'idle_sideeye',
      }
    : {
        id: 'q4-analyst',
        promptId: 'Setelah kasus disetujui, tim butuh file PDF dikirim ulang ke alamat penerima tambahan. Menu mana yang dipakai?',
        promptEn: 'After a case is approved, the team needs the PDF resent to an extra recipient. Which menu do you use?',
        options: [
          { labelId: 'Kirim Email', labelEn: 'Send Email' },
          { labelId: 'Deduplication', labelEn: 'Deduplication' },
          { labelId: 'Tentang', labelEn: 'About' },
        ],
        correctIndex: 0,
        explainId: 'Kirim Email khusus menangani pengiriman ulang dan penerusan PDF laporan secara tercatat.',
        explainEn: 'Send Email handles tracked PDF resends and forwards to default or custom recipients.',
        correctSprite: 'act_cheers_hype',
        wrongSprite: 'idle_pout',
      };

  return [q1, q2, q3, q4];
}

export const FEMME_POKE_GAGS: Array<{
  sprite: FemmeSpriteKey;
  textId: string;
  textEn: string;
}> = [
  {
    sprite: 'poke_peek',
    textId: 'Eits, kaget! Tips cepat: tekan Ctrl+K untuk lompat ke menu atau cari IP kapan saja.',
    textEn: 'Whoa, you found me! Quick tip: press Ctrl+K to jump to any menu or search an IP.',
  },
  {
    sprite: 'act_yes_wink',
    textId: 'Cek workspace ASOC / SOC / POC di atas sebelum mulai memproses alert ya~',
    textEn: 'Double-check ASOC / SOC / POC up top before processing alerts~',
  },
  {
    sprite: 'poke_flip_shot',
    textId: 'Wuzzz! Jangan lupa, klik Mulai Tutorial kalau mau aku pandu langsung di layar asli.',
    textEn: 'Whoosh! Click Start Tutorial anytime for a live spotlight walkthrough.',
  },
  {
    sprite: 'idle_blush',
    textId: 'H-hei, jangan diklik terus... mending langsung coba quiz singkatnya deh!',
    textEn: 'H-hey, quit poking me... go try the quick quiz instead!',
  },
];
