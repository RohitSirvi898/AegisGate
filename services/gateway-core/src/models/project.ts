import mongoose, { Document, Schema } from 'mongoose';

export type ApiKeyStatus = 'active' | 'revoked' | 'disabled';

export interface IProject extends Document {
  projectName: string;
  developerId: mongoose.Types.ObjectId;
  apiKeyHash?: string;
  apiKeyPrefix: string;
  apiKeyLast4: string;
  apiKeyStatus: ApiKeyStatus;
  apiKeyVersion: number;
  apiKeyCreatedAt: Date;
  apiKeyRotatedAt?: Date;
  apiKeyRevokedAt?: Date;
  targetUrl?: string;
  dryRun: boolean;
  enableLLMAudit: boolean;
  slackWebhookUrl?: string;
  discordWebhookUrl?: string;
  createdAt: Date;
}

export interface PublicProjectDto {
  _id: string;
  projectName: string;
  targetUrl: string;
  dryRun: boolean;
  enableLLMAudit: boolean;
  slackWebhookUrl: string;
  discordWebhookUrl: string;
  apiKeyPrefix: string;
  apiKeyLast4: string;
  apiKeyStatus: ApiKeyStatus;
  apiKeyVersion: number;
  apiKeyCreatedAt?: string;
  apiKeyRotatedAt?: string;
  apiKeyRevokedAt?: string;
  createdAt?: string;
}

const ProjectSchema = new Schema({
  projectName: { type: String, required: true, trim: true, maxlength: 120 },
  developerId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  // Only SHA-256 digest is persisted; excluded from default projections.
  apiKeyHash: { type: String, select: false },
  apiKeyPrefix: { type: String, default: '' },
  apiKeyLast4: { type: String, default: '' },
  apiKeyStatus: {
    type: String,
    enum: ['active', 'revoked', 'disabled'],
    default: 'active',
    required: true
  },
  apiKeyVersion: { type: Number, default: 1, required: true },
  apiKeyCreatedAt: { type: Date, default: Date.now },
  apiKeyRotatedAt: { type: Date },
  apiKeyRevokedAt: { type: Date },
  targetUrl: { type: String, default: '' },
  dryRun: { type: Boolean, default: true },
  enableLLMAudit: { type: Boolean, default: true },
  slackWebhookUrl: { type: String, default: '' },
  discordWebhookUrl: { type: String, default: '' },
  createdAt: { type: Date, default: Date.now }
});

// Unique partial index ensures only active projects with string digests are indexed uniquely.
ProjectSchema.index(
  { apiKeyHash: 1 },
  {
    unique: true,
    partialFilterExpression: {
      apiKeyHash: { $type: 'string' },
      apiKeyStatus: 'active'
    },
    name: 'uniq_active_apiKeyHash'
  }
);

export function toPublicProjectDto(doc: any): PublicProjectDto {
  const dto: PublicProjectDto = {
    _id: String(doc._id),
    projectName: String(doc.projectName || ''),
    targetUrl: String(doc.targetUrl || ''),
    dryRun: typeof doc.dryRun === 'boolean' ? doc.dryRun : true,
    enableLLMAudit: typeof doc.enableLLMAudit === 'boolean' ? doc.enableLLMAudit : true,
    slackWebhookUrl: String(doc.slackWebhookUrl || ''),
    discordWebhookUrl: String(doc.discordWebhookUrl || ''),
    apiKeyPrefix: String(doc.apiKeyPrefix || ''),
    apiKeyLast4: String(doc.apiKeyLast4 || ''),
    apiKeyStatus: (doc.apiKeyStatus === 'revoked' || doc.apiKeyStatus === 'disabled') ? doc.apiKeyStatus : 'active',
    apiKeyVersion: typeof doc.apiKeyVersion === 'number' ? doc.apiKeyVersion : 1
  };
  if (doc.apiKeyCreatedAt) dto.apiKeyCreatedAt = new Date(doc.apiKeyCreatedAt).toISOString();
  if (doc.apiKeyRotatedAt) dto.apiKeyRotatedAt = new Date(doc.apiKeyRotatedAt).toISOString();
  if (doc.apiKeyRevokedAt) dto.apiKeyRevokedAt = new Date(doc.apiKeyRevokedAt).toISOString();
  if (doc.createdAt) dto.createdAt = new Date(doc.createdAt).toISOString();
  return dto;
}

export const ProjectModel = mongoose.model<IProject>('Project', ProjectSchema, 'projects');
