import mongoose, { Document, Schema } from 'mongoose';

export type DeadLetterStatus = 'pending' | 'retrying' | 'replayed' | 'purged' | 'quarantined';

export interface IDeadLetter extends Document {
  schemaVersion?: number;
  deadLetterId?: string;
  eventId?: string;
  projectId: string | null;
  replayGeneration?: number;
  nextReplayGeneration?: number;
  status?: DeadLetterStatus;
  replayable?: boolean;
  claimToken?: string | null;
  claimExpiresAt?: Date | null;
  claimVersion?: number;
  canonicalEvent?: Record<string, unknown> | null;
  clientIp: string;
  endpoint: string;
  method: string;
  timestamp: Date;
  rawBody: string;
  errorReason: string;
  retryCount: number;
  quarantineDigest?: string;
  createdAt: Date;
  updatedAt?: Date;
}

const DeadLetterSchema = new Schema(
  {
    schemaVersion: { type: Number, required: false },
    deadLetterId: { type: String, required: false },
    eventId: { type: String, required: false },
    projectId: { type: String, required: false, default: null, index: true },
    replayGeneration: { type: Number, required: false },
    nextReplayGeneration: { type: Number, required: false },
    status: {
      type: String,
      enum: ['pending', 'retrying', 'replayed', 'purged', 'quarantined'],
      required: false
    },
    replayable: { type: Boolean, required: false },
    claimToken: { type: String, required: false, default: null },
    claimExpiresAt: { type: Date, required: false, default: null },
    claimVersion: { type: Number, required: false, default: 0 },
    canonicalEvent: { type: Schema.Types.Mixed, required: false, default: null },
    clientIp: { type: String, default: 'unknown' },
    endpoint: { type: String, default: '' },
    method: { type: String, default: 'POST' },
    timestamp: { type: Date, default: Date.now },
    rawBody: { type: String, default: '' },
    errorReason: { type: String, default: 'Processing failure' },
    retryCount: { type: Number, default: 0 },
    quarantineDigest: { type: String, required: false },
    createdAt: { type: Date, default: Date.now },
    updatedAt: { type: Date, default: Date.now }
  },
  {
    collection: 'dead_letters',
    versionKey: false
  }
);

DeadLetterSchema.index(
  { deadLetterId: 1 },
  {
    unique: true,
    partialFilterExpression: { deadLetterId: { $type: 'string' } },
    name: 'uniq_dead_letter_id_v2'
  }
);
DeadLetterSchema.index(
  { projectId: 1, createdAt: -1, _id: -1 },
  { name: 'idx_dlq_project_created_id' }
);

export const DeadLetterModel = mongoose.model<IDeadLetter>('DeadLetter', DeadLetterSchema, 'dead_letters');
