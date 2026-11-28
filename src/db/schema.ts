import {
  doublePrecision,
  index,
  integer,
  pgTable,
  primaryKey,
  text,
} from 'drizzle-orm/pg-core';

export const users = pgTable('users', {
  id: text('id').primaryKey(),
  firebase_uid: text('firebase_uid').unique(),
  email: text('email').notNull().unique(),
  password_hash: text('password_hash').notNull().default(''),
  display_name: text('display_name').notNull(),
  nickname: text('nickname').notNull().default(''),
  bio: text('bio').notNull().default(''),
  avatar_url: text('avatar_url').notNull().default(''),
  public_key_jwk: text('public_key_jwk').notNull().default(''),
  encrypted_key_backup: text('encrypted_key_backup').notNull().default(''),
  recovery_code_hash: text('recovery_code_hash').notNull().default(''),
  dark_mode: integer('dark_mode').notNull().default(0),
  email_verified: integer('email_verified').notNull().default(0),
  email_2fa_enabled: integer('email_2fa_enabled').notNull().default(0),
  last_seen_at: text('last_seen_at').notNull().default(''),
  mood_status: text('mood_status').notNull().default(''),
  personal_wallpaper_url: text('personal_wallpaper_url').notNull().default(''),
  personal_wallpaper_config_json: text('personal_wallpaper_config_json').notNull().default('{}'),
  created_at: text('created_at').notNull(),
});

export const emailVerifications = pgTable(
  'email_verifications',
  {
    id: text('id').primaryKey(),
    user_id: text('user_id').references(() => users.id, { onDelete: 'cascade' }),
    email: text('email').notNull(),
    purpose: text('purpose').notNull(),
    code_hash: text('code_hash').notNull(),
    attempts: integer('attempts').notNull().default(0),
    expires_at: text('expires_at').notNull(),
    consumed_at: text('consumed_at'),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_email_verifications_email').on(table.email, table.purpose, table.created_at)]
);

export const couples = pgTable('couples', {
  id: text('id').primaryKey(),
  name: text('name').notNull().default('Our Space'),
  start_date: text('start_date').notNull(),
  pin_hash: text('pin_hash').notNull().default(''),
  pin_failed_attempts: integer('pin_failed_attempts').notNull().default(0),
  pin_locked_until: text('pin_locked_until'),
  status: text('status').notNull().default('pending'),
  active_wallpaper_id: text('active_wallpaper_id'),
  couple_secret: text('couple_secret').notNull().default(''),
  created_at: text('created_at').notNull(),
});

export const coupleMembers = pgTable(
  'couple_members',
  {
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    user_id: text('user_id')
      .notNull()
      .unique()
      .references(() => users.id, { onDelete: 'cascade' }),
    role: text('role').notNull(),
    joined_at: text('joined_at').notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.couple_id, table.user_id] }),
    index('idx_couple_members_couple').on(table.couple_id),
  ]
);

export const invitations = pgTable('invitations', {
  id: text('id').primaryKey(),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  code: text('code').notNull().unique(),
  created_by: text('created_by')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  expires_at: text('expires_at').notNull(),
  used_by: text('used_by').references(() => users.id),
  used_at: text('used_at'),
  created_at: text('created_at').notNull(),
});

export const devices = pgTable('devices', {
  id: text('id').primaryKey(),
  user_id: text('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  device_name: text('device_name').notNull(),
  platform: text('platform').notNull(),
  public_key_jwk: text('public_key_jwk').notNull().default(''),
  last_active_at: text('last_active_at').notNull(),
  created_at: text('created_at').notNull(),
});

export const sessions = pgTable('sessions', {
  id: text('id').primaryKey(),
  token_hash: text('token_hash').notNull().unique(),
  user_id: text('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  device_id: text('device_id').notNull(),
  auth_method: text('auth_method').notNull().default('session'),
  expires_at: text('expires_at').notNull(),
  created_at: text('created_at').notNull(),
});

export const tasks = pgTable(
  'tasks',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    category: text('category').notNull(),
    assigned_to: text('assigned_to').references(() => users.id),
    title: text('title').notNull(),
    description: text('description').notNull().default(''),
    notes: text('notes').notNull().default(''),
    due_at: text('due_at'),
    reminder_at: text('reminder_at'),
    recurrence: text('recurrence').notNull().default('none'),
    is_completed: integer('is_completed').notNull().default(0),
    completed_by: text('completed_by').references(() => users.id),
    completed_at: text('completed_at'),
    created_by: text('created_by')
      .notNull()
      .references(() => users.id),
    created_at: text('created_at').notNull(),
    updated_at: text('updated_at').notNull(),
  },
  (table) => [index('idx_tasks_couple').on(table.couple_id)]
);

export const taskCompletions = pgTable('task_completions', {
  id: text('id').primaryKey(),
  task_id: text('task_id')
    .notNull()
    .references(() => tasks.id, { onDelete: 'cascade' }),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  completed_by: text('completed_by')
    .notNull()
    .references(() => users.id),
  completed_at: text('completed_at').notNull(),
  note: text('note').notNull().default(''),
});

export const locationPreferences = pgTable('location_preferences', {
  user_id: text('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  is_sharing: integer('is_sharing').notNull().default(0),
  is_paused: integer('is_paused').notNull().default(0),
  arrival_alerts_enabled: integer('arrival_alerts_enabled').notNull().default(0),
  updated_at: text('updated_at').notNull(),
});

export const locationUpdates = pgTable('location_updates', {
  user_id: text('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  latitude: doublePrecision('latitude').notNull(),
  longitude: doublePrecision('longitude').notNull(),
  accuracy: doublePrecision('accuracy').notNull().default(0),
  label: text('label').notNull().default(''),
  updated_at: text('updated_at').notNull(),
});

export const savedPlaces = pgTable('saved_places', {
  id: text('id').primaryKey(),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  latitude: doublePrecision('latitude').notNull(),
  longitude: doublePrecision('longitude').notNull(),
  radius_meters: integer('radius_meters').notNull().default(200),
  notify_on_arrival: integer('notify_on_arrival').notNull().default(1),
  created_by: text('created_by')
    .notNull()
    .references(() => users.id),
  created_at: text('created_at').notNull(),
});

export const messageAttachments = pgTable('message_attachments', {
  id: text('id').primaryKey(),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  uploader_id: text('uploader_id')
    .notNull()
    .references(() => users.id),
  file_path: text('file_path').notNull(),
  mime_type: text('mime_type').notNull(),
  original_name: text('original_name').notNull(),
  encrypted_iv: text('encrypted_iv').notNull().default(''),
  byte_size: integer('byte_size').notNull(),
  created_at: text('created_at').notNull(),
});

export const encryptedMessages = pgTable(
  'encrypted_messages',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    sender_id: text('sender_id')
      .notNull()
      .references(() => users.id),
    recipient_id: text('recipient_id')
      .notNull()
      .references(() => users.id),
    ciphertext: text('ciphertext').notNull(),
    iv: text('iv').notNull(),
    sender_pub_jwk: text('sender_pub_jwk').notNull().default(''),
    message_type: text('message_type').notNull().default('text'),
    attachment_id: text('attachment_id').references(() => messageAttachments.id),
    reply_to_id: text('reply_to_id'),
    reactions_json: text('reactions_json').notNull().default('{}'),
    is_edited: integer('is_edited').notNull().default(0),
    is_deleted: integer('is_deleted').notNull().default(0),
    delivered_at: text('delivered_at'),
    read_at: text('read_at'),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_messages_couple').on(table.couple_id, table.created_at)]
);

export const loveInteractions = pgTable('love_interactions', {
  id: text('id').primaryKey(),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  sender_id: text('sender_id')
    .notNull()
    .references(() => users.id),
  recipient_id: text('recipient_id')
    .notNull()
    .references(() => users.id),
  kind: text('kind').notNull(),
  message: text('message').notNull(),
  response_emoji: text('response_emoji'),
  responded_at: text('responded_at'),
  created_at: text('created_at').notNull(),
});

export const gameSessions = pgTable(
  'game_sessions',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    game_type: text('game_type').notNull(),
    state_json: text('state_json').notNull(),
    turn_user_id: text('turn_user_id').references(() => users.id),
    status: text('status').notNull().default('active'),
    score_a: integer('score_a').notNull().default(0),
    score_b: integer('score_b').notNull().default(0),
    updated_at: text('updated_at').notNull(),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_game_sessions_couple').on(table.couple_id, table.game_type, table.updated_at)]
);

export const plans = pgTable(
  'plans',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    category: text('category').notNull(),
    title: text('title').notNull(),
    description: text('description').notNull().default(''),
    target_date: text('target_date').notNull().default(''),
    budget: doublePrecision('budget').notNull().default(0),
    assigned_to: text('assigned_to').references(() => users.id),
    checklist_json: text('checklist_json').notNull().default('[]'),
    progress: integer('progress').notNull().default(0),
    notes: text('notes').notNull().default(''),
    status: text('status').notNull().default('planned'),
    created_by: text('created_by')
      .notNull()
      .references(() => users.id),
    updated_at: text('updated_at').notNull(),
  },
  (table) => [index('idx_plans_couple').on(table.couple_id)]
);

export const planUpdates = pgTable('plan_updates', {
  id: text('id').primaryKey(),
  plan_id: text('plan_id')
    .notNull()
    .references(() => plans.id, { onDelete: 'cascade' }),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  user_id: text('user_id')
    .notNull()
    .references(() => users.id),
  content: text('content').notNull(),
  created_at: text('created_at').notNull(),
});

export const memoryAlbums = pgTable('memory_albums', {
  id: text('id').primaryKey(),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  title: text('title').notNull(),
  cover_url: text('cover_url').notNull().default(''),
  created_by: text('created_by')
    .notNull()
    .references(() => users.id),
  created_at: text('created_at').notNull(),
});

export const memories = pgTable(
  'memories',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    album_id: text('album_id').references(() => memoryAlbums.id, { onDelete: 'set null' }),
    uploader_id: text('uploader_id')
      .notNull()
      .references(() => users.id),
    media_url: text('media_url').notNull(),
    media_type: text('media_type').notNull(),
    caption: text('caption').notNull().default(''),
    memory_date: text('memory_date').notNull(),
    location_label: text('location_label').notNull().default(''),
    is_favorite: integer('is_favorite').notNull().default(0),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_memories_couple').on(table.couple_id, table.memory_date)]
);

export const memoryComments = pgTable('memory_comments', {
  id: text('id').primaryKey(),
  memory_id: text('memory_id')
    .notNull()
    .references(() => memories.id, { onDelete: 'cascade' }),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  user_id: text('user_id')
    .notNull()
    .references(() => users.id),
  content: text('content').notNull(),
  created_at: text('created_at').notNull(),
});

export const specialDates = pgTable(
  'special_dates',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    title: text('title').notNull(),
    date_value: text('date_value').notNull(),
    category: text('category').notNull(),
    recurring_yearly: integer('recurring_yearly').notNull().default(1),
    reminder_days_before: integer('reminder_days_before').notNull().default(3),
    notes: text('notes').notNull().default(''),
    created_by: text('created_by')
      .notNull()
      .references(() => users.id),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_special_dates_couple').on(table.couple_id, table.date_value)]
);

export const wallpapers = pgTable(
  'wallpapers',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    created_by: text('created_by')
      .notNull()
      .references(() => users.id),
    title: text('title').notNull(),
    background_url: text('background_url').notNull(),
    template_id: text('template_id').notNull(),
    config_json: text('config_json').notNull(),
    status: text('status').notNull().default('proposed'),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_wallpapers_couple').on(table.couple_id, table.created_at)]
);

export const wallpaperApprovals = pgTable(
  'wallpaper_approvals',
  {
    wallpaper_id: text('wallpaper_id')
      .notNull()
      .references(() => wallpapers.id, { onDelete: 'cascade' }),
    user_id: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    approved: integer('approved').notNull(),
    responded_at: text('responded_at').notNull(),
  },
  (table) => [primaryKey({ columns: [table.wallpaper_id, table.user_id] })]
);

export const goals = pgTable(
  'goals',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    owner_id: text('owner_id')
      .notNull()
      .references(() => users.id),
    scope: text('scope').notNull(),
    title: text('title').notNull(),
    description: text('description').notNull().default(''),
    target_date: text('target_date').notNull().default(''),
    progress: integer('progress').notNull().default(0),
    is_completed: integer('is_completed').notNull().default(0),
    encouragement_note: text('encouragement_note').notNull().default(''),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_goals_couple').on(table.couple_id)]
);

export const habits = pgTable(
  'habits',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    owner_id: text('owner_id')
      .notNull()
      .references(() => users.id),
    title: text('title').notNull(),
    frequency: text('frequency').notNull().default('daily'),
    streak: integer('streak').notNull().default(0),
    last_completed_date: text('last_completed_date').notNull().default(''),
    history_json: text('history_json').notNull().default('[]'),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_habits_couple').on(table.couple_id)]
);

export const notifications = pgTable(
  'notifications',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    user_id: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    type: text('type').notNull(),
    title: text('title').notNull(),
    body: text('body').notNull(),
    payload_json: text('payload_json').notNull().default('{}'),
    is_read: integer('is_read').notNull().default(0),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_notifications_user').on(table.user_id, table.is_read)]
);

export const notificationPreferences = pgTable('notification_preferences', {
  user_id: text('user_id')
    .primaryKey()
    .references(() => users.id, { onDelete: 'cascade' }),
  messages: integer('messages').notNull().default(1),
  love: integer('love').notNull().default(1),
  tasks: integer('tasks').notNull().default(1),
  memories: integer('memories').notNull().default(1),
  dates: integer('dates').notNull().default(1),
  plans: integer('plans').notNull().default(1),
  games: integer('games').notNull().default(1),
  location: integer('location').notNull().default(1),
  wallpapers: integer('wallpapers').notNull().default(1),
  notes: integer('notes').notNull().default(1),
  spin: integer('spin').notNull().default(1),
  bucket: integer('bucket').notNull().default(1),
});

export const savedVerses = pgTable('saved_verses', {
  id: text('id').primaryKey(),
  couple_id: text('couple_id')
    .notNull()
    .references(() => couples.id, { onDelete: 'cascade' }),
  user_id: text('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  reference: text('reference').notNull(),
  verse_text: text('verse_text').notNull(),
  note: text('note').notNull().default(''),
  created_at: text('created_at').notNull(),
});

export const spinActivities = pgTable(
  'spin_activities',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    created_by: text('created_by')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    title: text('title').notNull(),
    category: text('category').notNull(),
    description: text('description').notNull().default(''),
    is_custom: integer('is_custom').notNull().default(0),
    is_unavailable: integer('is_unavailable').notNull().default(0),
    last_completed_at: text('last_completed_at').notNull().default(''),
    completion_count: integer('completion_count').notNull().default(0),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_spin_activities_couple').on(table.couple_id, table.category)]
);

export const spinHistory = pgTable(
  'spin_history',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    activity_id: text('activity_id').references(() => spinActivities.id, { onDelete: 'set null' }),
    spun_by: text('spun_by')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    title: text('title').notNull(),
    category: text('category').notNull(),
    status: text('status').notNull().default('pending'),
    acted_by: text('acted_by').references(() => users.id),
    created_at: text('created_at').notNull(),
    updated_at: text('updated_at').notNull(),
  },
  (table) => [index('idx_spin_history_couple').on(table.couple_id, table.created_at)]
);

export const bucketListItems = pgTable(
  'bucket_list_items',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    created_by: text('created_by')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    category: text('category').notNull(),
    title: text('title').notNull(),
    notes: text('notes').notNull().default(''),
    link_url: text('link_url').notNull().default(''),
    image_url: text('image_url').notNull().default(''),
    price_label: text('price_label').notNull().default(''),
    priority: text('priority').notNull().default('medium'),
    status: text('status').notNull().default('wishlist'),
    claimed_by: text('claimed_by').references(() => users.id),
    hearts_json: text('hearts_json').notNull().default('[]'),
    created_at: text('created_at').notNull(),
    updated_at: text('updated_at').notNull(),
  },
  (table) => [index('idx_bucket_list_couple').on(table.couple_id, table.category)]
);

export const coupleNotes = pgTable(
  'couple_notes',
  {
    id: text('id').primaryKey(),
    couple_id: text('couple_id')
      .notNull()
      .references(() => couples.id, { onDelete: 'cascade' }),
    author_id: text('author_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    recipient_id: text('recipient_id').references(() => users.id),
    category: text('category').notNull(),
    title: text('title').notNull(),
    content: text('content').notNull(),
    open_when_prompt: text('open_when_prompt').notNull().default(''),
    opened_at: text('opened_at'),
    scheduled_at: text('scheduled_at'),
    scheduled_notified: integer('scheduled_notified').notNull().default(0),
    is_draft: integer('is_draft').notNull().default(0),
    background_theme: text('background_theme').notNull().default('blush_cream'),
    image_url: text('image_url').notNull().default(''),
    linked_memory_id: text('linked_memory_id'),
    linked_date_id: text('linked_date_id'),
    reactions_json: text('reactions_json').notNull().default('{}'),
    favorited_by_json: text('favorited_by_json').notNull().default('[]'),
    archived_by_json: text('archived_by_json').notNull().default('[]'),
    created_at: text('created_at').notNull(),
    updated_at: text('updated_at').notNull(),
  },
  (table) => [index('idx_couple_notes_couple').on(table.couple_id, table.category, table.created_at)]
);

export const aiMessages = pgTable(
  'ai_messages',
  {
    id: text('id').primaryKey(),
    user_id: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    couple_id: text('couple_id').references(() => couples.id, { onDelete: 'set null' }),
    role: text('role').notNull(),
    content: text('content').notNull(),
    created_at: text('created_at').notNull(),
  },
  (table) => [index('idx_ai_messages_user').on(table.user_id, table.created_at)]
);
