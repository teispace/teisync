// The Kotlin runtime over the teisync C ABI (through the JNI shim, crates/jni): suspend calls, Flows with
// credit-based backpressure, cancellation and errors. Request and reply types are generated from teisync.client.v1
// (com.teispace.teisync.proto, scripts/gen.sh).
package com.teispace.teisync

import com.google.protobuf.ByteString
import com.google.protobuf.InvalidProtocolBufferException
import com.google.protobuf.MessageLite
import com.teispace.teisync.proto.client.v1.AccountCardReply
import com.teispace.teisync.proto.client.v1.AccountHasKeysReply
import com.teispace.teisync.proto.client.v1.AccountReply
import com.teispace.teisync.proto.client.v1.AddLiveShareReply
import com.teispace.teisync.proto.client.v1.AppendSeriesReply
import com.teispace.teisync.proto.client.v1.AskToJoinReply
import com.teispace.teisync.proto.client.v1.AttachReply
import com.teispace.teisync.proto.client.v1.ConflictedReply
import com.teispace.teisync.proto.client.v1.ConflictsReply
import com.teispace.teisync.proto.client.v1.CopyToLocalReply
import com.teispace.teisync.proto.client.v1.CouldntSyncReply
import com.teispace.teisync.proto.client.v1.CreateInviteReply
import com.teispace.teisync.proto.client.v1.CreateLocalSpaceReply
import com.teispace.teisync.proto.client.v1.CreateShareReply
import com.teispace.teisync.proto.client.v1.CreatePrivateSpaceReply
import com.teispace.teisync.proto.client.v1.DeriveIdReply
import com.teispace.teisync.proto.client.v1.DeriveIdRequestKt
import com.teispace.teisync.proto.client.v1.DevicesReply
import com.teispace.teisync.proto.client.v1.DropLiveShareReply
import com.teispace.teisync.proto.client.v1.EphemeralItem
import com.teispace.teisync.proto.client.v1.EvictedRecord
import com.teispace.teisync.proto.client.v1.EvictedReply
import com.teispace.teisync.proto.client.v1.FetchReply
import com.teispace.teisync.proto.client.v1.FetchVariantReply
import com.teispace.teisync.proto.client.v1.FetchVariantToPathReply
import com.teispace.teisync.proto.client.v1.FileInfoReply
import com.teispace.teisync.proto.client.v1.FileUsageReply
import com.teispace.teisync.proto.client.v1.FrankingCommitmentReply
import com.teispace.teisync.proto.client.v1.FrankingOpeningKeyReply
import com.teispace.teisync.proto.client.v1.FrankingReply
import com.teispace.teisync.proto.client.v1.GetReply
import com.teispace.teisync.proto.client.v1.HasKeyReply
import com.teispace.teisync.proto.client.v1.ImportLocalReply
import com.teispace.teisync.proto.client.v1.InvitationsReply
import com.teispace.teisync.proto.client.v1.InvitesReply
import com.teispace.teisync.proto.client.v1.KvEntriesReply
import com.teispace.teisync.proto.client.v1.HandOverReply
import com.teispace.teisync.proto.client.v1.KvGetReply
import com.teispace.teisync.proto.client.v1.LeaveWithReply
import com.teispace.teisync.proto.client.v1.LeftSpacesReply
import com.teispace.teisync.proto.client.v1.LocalSpacesReply
import com.teispace.teisync.proto.client.v1.LostClaimsReply
import com.teispace.teisync.proto.client.v1.LinkBeginReply
import com.teispace.teisync.proto.client.v1.LinkCodeReply
import com.teispace.teisync.proto.client.v1.LinkFinishReply
import com.teispace.teisync.proto.client.v1.LinkRequestReply
import com.teispace.teisync.proto.client.v1.LinkRequestsReply
import com.teispace.teisync.proto.client.v1.ListReply
import com.teispace.teisync.proto.client.v1.LiveSharesReply
import com.teispace.teisync.proto.client.v1.MembersReply
import com.teispace.teisync.proto.client.v1.Method
import com.teispace.teisync.proto.client.v1.OffloadReply
import com.teispace.teisync.proto.client.v1.OpenReply
import com.teispace.teisync.proto.client.v1.PendingReply
import com.teispace.teisync.proto.client.v1.PinnedRecord
import com.teispace.teisync.proto.client.v1.PinnedReply
import com.teispace.teisync.proto.client.v1.PresenceReply
import com.teispace.teisync.proto.client.v1.ResolveReply
import com.teispace.teisync.proto.client.v1.SendEphemeralHttpReply
import com.teispace.teisync.proto.client.v1.SyncInfoReply
import com.teispace.teisync.proto.client.v1.UnsyncedReply
import com.teispace.teisync.proto.client.v1.WatchersReply
import com.teispace.teisync.proto.client.v1.PrivateStateReply
import com.teispace.teisync.proto.client.v1.ExportSpaceReply
import com.teispace.teisync.proto.client.v1.ImportSpaceReply
import com.teispace.teisync.proto.client.v1.QuarantinedReply
import com.teispace.teisync.proto.client.v1.QueryReply
import com.teispace.teisync.proto.client.v1.SearchReply
import com.teispace.teisync.proto.client.v1.HistoryReply
import com.teispace.teisync.proto.client.v1.Touched
import com.teispace.teisync.proto.client.v1.TrashReply
import com.teispace.teisync.proto.client.v1.UndoReply
import com.teispace.teisync.proto.client.v1.ReadSeriesReply
import com.teispace.teisync.proto.client.v1.RecoverReply
import com.teispace.teisync.proto.client.v1.RecoveryCodeReply
import com.teispace.teisync.proto.client.v1.RedeemInviteReply
import com.teispace.teisync.proto.client.v1.SealForSpaceReply
import com.teispace.teisync.proto.client.v1.SpacesReply
import com.teispace.teisync.proto.client.v1.StatusItem
import com.teispace.teisync.proto.client.v1.SubscribeReply
import com.teispace.teisync.proto.client.v1.UploadStateReply
import com.teispace.teisync.proto.client.v1.VerifyRecordReply
import com.teispace.teisync.proto.client.v1.ReportTransferReply
import com.teispace.teisync.proto.client.v1.TransferPlanReply
import com.teispace.teisync.proto.client.v1.conflictedRequest
import com.teispace.teisync.proto.client.v1.conflictsRequest
import com.teispace.teisync.proto.client.v1.copyChanges
import com.teispace.teisync.proto.client.v1.copyPending
import com.teispace.teisync.proto.client.v1.copyToLocalRequest
import com.teispace.teisync.proto.client.v1.createLocalSpaceRequest
import com.teispace.teisync.proto.client.v1.deleteLocalSpaceRequest
import com.teispace.teisync.proto.client.v1.discardPendingRequest
import com.teispace.teisync.proto.client.v1.flushRequest
import com.teispace.teisync.proto.client.v1.importLocalRequest
import com.teispace.teisync.proto.client.v1.localSpacesRequest
import com.teispace.teisync.proto.client.v1.planDownloadRequest
import com.teispace.teisync.proto.client.v1.planUploadsRequest
import com.teispace.teisync.proto.client.v1.reportTransferRequest
import com.teispace.teisync.proto.client.v1.WindowReply
import com.teispace.teisync.proto.client.v1.acceptRequest
import com.teispace.teisync.proto.client.v1.accountCardRequest
import com.teispace.teisync.proto.client.v1.accountHasKeysRequest
import com.teispace.teisync.proto.client.v1.accountRequest
import com.teispace.teisync.proto.client.v1.addLiveShareRequest
import com.teispace.teisync.proto.client.v1.addMemberRequest
import com.teispace.teisync.proto.client.v1.appendSeriesRequest
import com.teispace.teisync.proto.client.v1.askToJoinRequest
import com.teispace.teisync.proto.client.v1.attachPathRequest
import com.teispace.teisync.proto.client.v1.attachRequest
import com.teispace.teisync.proto.client.v1.attachSpaceRequest
import com.teispace.teisync.proto.client.v1.changesRequest
import com.teispace.teisync.proto.client.v1.couldntSyncRequest
import com.teispace.teisync.proto.client.v1.createInviteRequest
import com.teispace.teisync.proto.client.v1.createShareRequest
import com.teispace.teisync.proto.client.v1.createPrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.declineRequest
import com.teispace.teisync.proto.client.v1.deletePrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.deleteSeriesRequest
import com.teispace.teisync.proto.client.v1.detachSpaceRequest
import com.teispace.teisync.proto.client.v1.deriveIdRequest
import com.teispace.teisync.proto.client.v1.devicesRequest
import com.teispace.teisync.proto.client.v1.dismissLeftSpacesRequest
import com.teispace.teisync.proto.client.v1.dismissLostClaimsRequest
import com.teispace.teisync.proto.client.v1.dropLiveShareRequest
import com.teispace.teisync.proto.client.v1.ephemeralRequest
import com.teispace.teisync.proto.client.v1.evictedRequest
import com.teispace.teisync.proto.client.v1.fetchRequest
import com.teispace.teisync.proto.client.v1.fetchToPathRequest
import com.teispace.teisync.proto.client.v1.fetchVariantRequest
import com.teispace.teisync.proto.client.v1.fetchVariantToPathRequest
import com.teispace.teisync.proto.client.v1.fileInfoRequest
import com.teispace.teisync.proto.client.v1.fileUsageRequest
import com.teispace.teisync.proto.client.v1.filesConfig
import com.teispace.teisync.proto.client.v1.frankingCommitmentRequest
import com.teispace.teisync.proto.client.v1.frankingOpeningKeyRequest
import com.teispace.teisync.proto.client.v1.frankingRequest
import com.teispace.teisync.proto.client.v1.getRequest
import com.teispace.teisync.proto.client.v1.hasKeyRequest
import com.teispace.teisync.proto.client.v1.invitationsRequest
import com.teispace.teisync.proto.client.v1.invitesRequest
import com.teispace.teisync.proto.client.v1.handOverRequest
import com.teispace.teisync.proto.client.v1.inviteRequest
import com.teispace.teisync.proto.client.v1.kvEntriesRequest
import com.teispace.teisync.proto.client.v1.kvGetRequest
import com.teispace.teisync.proto.client.v1.leaveRequest
import com.teispace.teisync.proto.client.v1.leaveWithRequest
import com.teispace.teisync.proto.client.v1.leftSpacesRequest
import com.teispace.teisync.proto.client.v1.lostClaimsRequest
import com.teispace.teisync.proto.client.v1.linkApproveRequest
import com.teispace.teisync.proto.client.v1.linkBeginRequest
import com.teispace.teisync.proto.client.v1.linkCancelRequest
import com.teispace.teisync.proto.client.v1.linkCodeRequest
import com.teispace.teisync.proto.client.v1.linkDenyRequest
import com.teispace.teisync.proto.client.v1.linkFinishRequest
import com.teispace.teisync.proto.client.v1.linkRequestRequest
import com.teispace.teisync.proto.client.v1.linkRequestsRequest
import com.teispace.teisync.proto.client.v1.listRequest
import com.teispace.teisync.proto.client.v1.liveSharesRequest
import com.teispace.teisync.proto.client.v1.membersRequest
import com.teispace.teisync.proto.client.v1.newRecoveryCodeRequest
import com.teispace.teisync.proto.client.v1.offloadRequest
import com.teispace.teisync.proto.client.v1.openPrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.openRequest
import com.teispace.teisync.proto.client.v1.openSealedRequest
import com.teispace.teisync.proto.client.v1.parseRecoveryCodeRequest
import com.teispace.teisync.proto.client.v1.pendingRequest
import com.teispace.teisync.proto.client.v1.pinRequest
import com.teispace.teisync.proto.client.v1.pinnedRequest
import com.teispace.teisync.proto.client.v1.presenceRequest
import com.teispace.teisync.proto.client.v1.privateStateRequest
import com.teispace.teisync.proto.client.v1.exportSpaceRequest
import com.teispace.teisync.proto.client.v1.importSpaceRequest
import com.teispace.teisync.proto.client.v1.quarantinedRequest
import com.teispace.teisync.proto.client.v1.readSeriesRequest
import com.teispace.teisync.proto.client.v1.queryRequest
import com.teispace.teisync.proto.client.v1.recoverRequest
import com.teispace.teisync.proto.client.v1.redeemInviteRequest
import com.teispace.teisync.proto.client.v1.refreshRequest
import com.teispace.teisync.proto.client.v1.releaseFileRequest
import com.teispace.teisync.proto.client.v1.removeMemberRequest
import com.teispace.teisync.proto.client.v1.resolveRequest
import com.teispace.teisync.proto.client.v1.revokeDeviceRequest
import com.teispace.teisync.proto.client.v1.AdoptAccountChangeReply
import com.teispace.teisync.proto.client.v1.IdentityChangesReply
import com.teispace.teisync.proto.client.v1.adoptAccountChangeRequest
import com.teispace.teisync.proto.client.v1.identityChangesRequest
import com.teispace.teisync.proto.client.v1.resetAccountRequest
import com.teispace.teisync.proto.client.v1.rotateAccountRequest
import com.teispace.teisync.proto.client.v1.readShareRequest
import com.teispace.teisync.proto.client.v1.revokeInviteRequest
import com.teispace.teisync.proto.client.v1.revokeShareRequest
import com.teispace.teisync.proto.client.v1.sharesRequest
import com.teispace.teisync.proto.client.v1.cancelScheduledRequest
import com.teispace.teisync.proto.client.v1.extendScheduledRequest
import com.teispace.teisync.proto.client.v1.scheduleNotifyRequest
import com.teispace.teisync.proto.client.v1.noticeBundleRequest
import com.teispace.teisync.proto.client.v1.notifyRequest
import com.teispace.teisync.proto.client.v1.openPushRequest
import com.teispace.teisync.proto.client.v1.pushTargetsRequest
import com.teispace.teisync.proto.client.v1.removePushTargetRequest
import com.teispace.teisync.proto.client.v1.setPushTargetRequest
import com.teispace.teisync.proto.client.v1.scheduledRequest
import com.teispace.teisync.proto.client.v1.supportRequestsRequest
import com.teispace.teisync.proto.client.v1.approveSupportRequest
import com.teispace.teisync.proto.client.v1.denySupportRequest
import com.teispace.teisync.proto.client.v1.revokeSupportRequest
import com.teispace.teisync.proto.client.v1.saveRecoveryRequest
import com.teispace.teisync.proto.client.v1.PasskeyPrfInputReply
import com.teispace.teisync.proto.client.v1.PasskeyRefReply
import com.teispace.teisync.proto.client.v1.PasskeyWrapsReply
import com.teispace.teisync.proto.client.v1.DeletePasskeyWrapReply
import com.teispace.teisync.proto.client.v1.passkeyPrfInputRequest
import com.teispace.teisync.proto.client.v1.passkeyRefRequest
import com.teispace.teisync.proto.client.v1.savePasskeyWrapRequest
import com.teispace.teisync.proto.client.v1.passkeyWrapsRequest
import com.teispace.teisync.proto.client.v1.deletePasskeyWrapRequest
import com.teispace.teisync.proto.client.v1.recoverWithPasskeyRequest
import com.teispace.teisync.proto.client.v1.sealForSpaceRequest
import com.teispace.teisync.proto.client.v1.sealPurpose
import com.teispace.teisync.proto.client.v1.searchRequest
import com.teispace.teisync.proto.client.v1.historyRequest
import com.teispace.teisync.proto.client.v1.syncInfoRequest
import com.teispace.teisync.proto.client.v1.trashRequest
import com.teispace.teisync.proto.client.v1.undoRequest
import com.teispace.teisync.proto.client.v1.sendEphemeralHttpRequest
import com.teispace.teisync.proto.client.v1.sendRequest
import com.teispace.teisync.proto.client.v1.unsyncedRequest
import com.teispace.teisync.proto.client.v1.unwatchRequest
import com.teispace.teisync.proto.client.v1.watchRequest
import com.teispace.teisync.proto.client.v1.watchersRequest
import com.teispace.teisync.proto.client.v1.seriesPoints
import com.teispace.teisync.proto.client.v1.setRoleRequest
import com.teispace.teisync.proto.client.v1.setTokenRequest
import com.teispace.teisync.proto.client.v1.setTransferConditionsRequest
import com.teispace.teisync.proto.client.v1.setTransferPolicyRequest
import com.teispace.teisync.proto.client.v1.spacesRequest
import com.teispace.teisync.proto.client.v1.startPrivateSpaceRequest
import com.teispace.teisync.proto.client.v1.startRequest
import com.teispace.teisync.proto.client.v1.statusRequest
import com.teispace.teisync.proto.client.v1.stopRequest
import com.teispace.teisync.proto.client.v1.subscribeRequest
import com.teispace.teisync.proto.client.v1.unpinRequest
import com.teispace.teisync.proto.client.v1.unsubscribeRequest
import com.teispace.teisync.proto.client.v1.uploadStateRequest
import com.teispace.teisync.proto.client.v1.verifyRecordRequest
import com.teispace.teisync.proto.client.v1.wakeSpaceRequest
import com.teispace.teisync.proto.client.v1.windowRequest
import com.teispace.teisync.proto.client.v1.wipeRequest
import com.teispace.teisync.proto.client.v1.writeRequest
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import com.teispace.teisync.proto.client.v1.ContactRecoveryAskReply
import com.teispace.teisync.proto.client.v1.ContactRecoveryCodeReply
import com.teispace.teisync.proto.client.v1.ContactRecoveryCollectReply
import com.teispace.teisync.proto.client.v1.ContactRecoveryStartReply
import com.teispace.teisync.proto.client.v1.DeleteRecoveryContactsReply
import com.teispace.teisync.proto.client.v1.RecoveryAskBeginReply
import com.teispace.teisync.proto.client.v1.RecoveryAsksReply
import com.teispace.teisync.proto.client.v1.RecoveryContactsReply
import com.teispace.teisync.proto.client.v1.contactRecoveryAskRequest
import com.teispace.teisync.proto.client.v1.contactRecoveryCancelRequest
import com.teispace.teisync.proto.client.v1.contactRecoveryCodeRequest
import com.teispace.teisync.proto.client.v1.contactRecoveryCollectRequest
import com.teispace.teisync.proto.client.v1.contactRecoveryFinishRequest
import com.teispace.teisync.proto.client.v1.contactRecoveryStartRequest
import com.teispace.teisync.proto.client.v1.deleteRecoveryContactsRequest
import com.teispace.teisync.proto.client.v1.recoveryAskApproveRequest
import com.teispace.teisync.proto.client.v1.recoveryAskBeginRequest
import com.teispace.teisync.proto.client.v1.recoveryAskDenyRequest
import com.teispace.teisync.proto.client.v1.recoveryAsksRequest
import com.teispace.teisync.proto.client.v1.recoveryContactsRequest
import com.teispace.teisync.proto.client.v1.saveRecoveryContactsRequest
import com.teispace.teisync.proto.client.v1.Error as ErrorMessage
import com.teispace.teisync.proto.client.v1.SchemaFormat as SchemaFormatMessage

public typealias SyncStatus = com.teispace.teisync.proto.client.v1.SyncStatus
public typealias ErrorCode = com.teispace.teisync.proto.client.v1.ErrorCode
public typealias Row = com.teispace.teisync.proto.client.v1.Row
public typealias WriteOp = com.teispace.teisync.proto.client.v1.WriteOp
public typealias WriteReply = com.teispace.teisync.proto.client.v1.WriteReply
public typealias MutationCall = com.teispace.teisync.proto.client.v1.MutationCall
public typealias ChangesItem = com.teispace.teisync.proto.client.v1.ChangesItem
public typealias Value = com.teispace.teisync.proto.sync.v1.ValueMsg
public typealias Window = com.teispace.teisync.proto.client.v1.Window
public typealias KvEntry = com.teispace.teisync.proto.client.v1.KvEntry
public typealias FileMode = com.teispace.teisync.proto.client.v1.FileMode
public typealias UploadState = com.teispace.teisync.proto.client.v1.UploadState
public typealias UploadPhase = com.teispace.teisync.proto.client.v1.UploadPhase
/** Transfers for the host's background service to run ([TeisyncClient.planUploads], [TeisyncClient.planDownload]). */
public typealias TransferPlan = com.teispace.teisync.proto.client.v1.TransferPlanReply
/** One request of a [TransferPlan]. */
public typealias TransferTask = com.teispace.teisync.proto.client.v1.TransferTask
/** What a reported task meant for its file ([TeisyncClient.reportTransfer]). */
public typealias TransferReport = com.teispace.teisync.proto.client.v1.ReportTransferReply
/** The state in a [TransferReport]. */
public typealias TransferState = com.teispace.teisync.proto.client.v1.TransferState
public typealias Role = com.teispace.teisync.proto.client.v1.Role
public typealias Member = com.teispace.teisync.proto.client.v1.Member
/** A member's move to a new identity (`oldIdentity` to `newIdentity`): the same account, with new keys. */
public typealias IdentityChange = com.teispace.teisync.proto.client.v1.IdentityChange
public typealias Ephemeral = com.teispace.teisync.proto.client.v1.Ephemeral
/**
 * What the server did with one message of [TeisyncClient.sendEphemeralHttp]: `delivery`, `error` when refused, and
 * `watchers` (with `hasWatchers()`): how many other devices watch the channel.
 */
public typealias EphemeralPublished = com.teispace.teisync.proto.client.v1.EphemeralPublished

/** Sent, superseded by a newer message on the same channel, dropped over the channel's rate, or refused. */
public typealias EphemeralDelivery = com.teispace.teisync.proto.client.v1.EphemeralDelivery
public typealias SpaceGrant = com.teispace.teisync.proto.client.v1.SpaceGrant
public typealias SpaceMode = com.teispace.teisync.proto.client.v1.SpaceMode

/** How far a private space is on this device ([TeisyncClient.privateState]). */
public typealias PrivateState = com.teispace.teisync.proto.client.v1.PrivateState

/** What [TeisyncClient.exportSpace] wrote: `counts`, `files`, and `missingFilesList` (blob ids it couldn't get). */
public typealias ExportSummary = ExportSpaceReply

/** What [TeisyncClient.importSpace] read: the new local `space`, `counts`, `files` and `missingFiles`. */
public typealias ImportSummary = ImportSpaceReply
public typealias SpaceStatus = com.teispace.teisync.proto.client.v1.SpaceStatus
public typealias Invitation = com.teispace.teisync.proto.client.v1.Invitation

/** An invite code an admin made: `code` to pass on, `id` to list or revoke it, `expiresMs`. */
public typealias CreatedInvite = CreateInviteReply

/** An open invitation by code. */
public typealias OpenInvite = com.teispace.teisync.proto.client.v1.OpenInvite

/** What a redeemed invite code offers: `space`, `role`, `history`. */
public typealias RedeemedInvite = RedeemInviteReply

/** A share link just made: `url` to hand out (its fragment carries the secret), `id` to revoke it, `expiresMs`. */
public typealias CreatedShare = CreateShareReply

/**
 * One of a space's live share links: `id`, `createdMs`, `expiresMs`, `maxOpens` (0: no cap), `opens`, `pin`,
 * `locked`.
 */
public typealias ShareLinkInfo = com.teispace.teisync.proto.client.v1.ShareLinkInfo

/** What a share link shows: `contentType`, `title`, `body`. */
public typealias SharedContent = com.teispace.teisync.proto.client.v1.ReadShareReply

/** A share link this device seals live copies for: `id`, `space`, `channel`, `expiresMs`. */
public typealias LiveShare = com.teispace.teisync.proto.client.v1.LiveShare

/** How urgent a notification is: critical, time-sensitive, normal or background. */
public typealias NotifyClass = com.teispace.teisync.proto.client.v1.NotifyClass

/**
 * One of the account's armed scheduled notifications: `name`, `space`, `dueMs`, `silenceMs` (0 for a set time),
 * `createdMs`, `extendOn` (the channel whose messages extend it; empty for none).
 */
public typealias ScheduledNotify = com.teispace.teisync.proto.client.v1.ScheduledNotify
/** A support operator's request to act for this account (#191); `usedMs` and the others are 0 when not yet. */
public typealias SupportRequest = com.teispace.teisync.proto.client.v1.SupportRequest
/** Where a support request stands. */
public typealias SupportStatus = com.teispace.teisync.proto.client.v1.SupportStatus

/** The push service a target is reached through: APNs, its sandbox, FCM or Web Push. */
public typealias PushPlatform = com.teispace.teisync.proto.client.v1.PushPlatform

/** What a push target shows: the app's notifications, or a Live Activity's updates (APNs only). */
public typealias PushKind = com.teispace.teisync.proto.client.v1.PushKind

/** One of this device's push targets: `id`, `platform`, `topic`, `kind`, `updatedMs` (never its token). */
public typealias PushTargetInfo = com.teispace.teisync.proto.client.v1.PushTargetInfo

/** A notification the server took: its `id` (every push of it carries it) and how many `recipients` it goes to. */
public typealias Notified = com.teispace.teisync.proto.client.v1.NotifyReply

/**
 * A push, opened: `id` (the same on every retry), `notice`, `space`, `from` (as the server says), `notifyClass`,
 * `collapseKey`, `createdMs`, `sender` (the identity the seal proves; empty when nothing was sealed), `epoch`,
 * `payload` (opened, or as given outside a private space) and `disclosed`.
 */
public typealias PushNotice = com.teispace.teisync.proto.client.v1.OpenPushReply

/** When a scheduled notification fires. */
public sealed class FireWhen {
    /** At [ms] (Unix milliseconds, at most 30 days ahead); a time already past fires at once. */
    public data class At(val ms: Long) : FireWhen()

    /**
     * Once the account's devices have been silent [ms] milliseconds (5 seconds to 7 days): arming and every
     * [TeisyncClient.extendScheduled] make it due that long from then.
     */
    public data class Silence(val ms: Long) : FireWhen()

    /**
     * As [Silence], and the account's messages on [channel] (an ephemeral channel declared in the schema) in the
     * timer's space count as extends: what [TeisyncClient.send] or [TeisyncClient.sendEphemeralHttp] sends there from
     * any of its devices, such as a rider's live location, so the app needn't send heartbeats too. Another account's
     * messages don't count. A message counts within a quarter of the silence (at most 30 s), so send at least every
     * half of it.
     */
    public data class SilenceOn(val ms: Long, val channel: String) : FireWhen()
}
public typealias LocalChange = com.teispace.teisync.proto.client.v1.LocalChange
public typealias CouldntSync = com.teispace.teisync.proto.client.v1.CouldntSync
public typealias Quarantined = com.teispace.teisync.proto.client.v1.Quarantined
/** A space this device dropped because the account lost access to it: `space`, `kind`, `leftMs`, `couldntSync`. */
public typealias LeftSpace = com.teispace.teisync.proto.client.v1.LeftSpace
public typealias LostClaim = com.teispace.teisync.proto.client.v1.LostClaim

/**
 * What hasn't reached the server yet ([TeisyncClient.unsynced], [TeisyncClient.flush]): `changes` in the outbox and
 * file `uploads` waiting to go. Both 0: everything reached the server.
 */
public typealias Unsynced = com.teispace.teisync.proto.client.v1.UnsyncedReply

/** A space that lives only on this device: `space`, `kind` and `createdMs`. */
public typealias LocalSpace = com.teispace.teisync.proto.client.v1.LocalSpace

/** What [TeisyncClient.importLocal] wrote: `records`, `entries` (kv) and `chunks` (series), and likely `duplicates`. */
public typealias ImportedLocal = com.teispace.teisync.proto.client.v1.ImportLocalReply

/** A likely duplicate an import found: the `imported` record and the one the space already had (`existing`). */
public typealias LocalDuplicate = com.teispace.teisync.proto.client.v1.LocalDuplicate

/** What [TeisyncClient.copyToLocal] copies into a local space. */
public sealed class CopyToLocal {
    /** The records and kv entries every pending change touches ("keep a copy" of what didn't sync). */
    public data object Pending : CopyToLocal()

    /** The records and kv entries these pending changes touch (`LocalChange.changeId` from [TeisyncClient.pending]). */
    public data class Changes(val changes: List<ByteString>) : CopyToLocal()

    /** Every record and kv entry of [space]. */
    public data class Space(val space: ByteString) : CopyToLocal()
}

/**
 * Where sync stands: `status`, `pending` (changes waiting to reach the server), `uploads` (files waiting to go),
 * `couldntSync` (changes it refused), and `lastError` (when `hasLastError()`) saying why sync last stopped working.
 */
public typealias SyncInfo = com.teispace.teisync.proto.client.v1.SyncInfoReply

/** A `review` field's open conflict: the value `shown` and the `others` written concurrently, oldest first. */
public typealias Conflict = com.teispace.teisync.proto.client.v1.Conflict

/** A record a search found ([TeisyncClient.search]): `space`, `id`, `score` (BM25, higher is better), `snippet`. */
public typealias SearchHit = com.teispace.teisync.proto.client.v1.SearchHit

/**
 * How a search marks up each hit's excerpt: `open` and `close` around matched words, `ellipsis` where the text is cut,
 * `tokens` the most words (0 takes 16, at most 64).
 */
public typealias SearchSnippet = com.teispace.teisync.proto.client.v1.SearchSnippet

/**
 * One change that altered a record ([TeisyncClient.history]): `changeId`, `device`, `author` (empty when unknown), `hlc`,
 * `created`, `deleted` when it deleted (true) or restored (false) the record (`hasDeleted()`), and `fieldsList`.
 */
public typealias HistoryEntry = com.teispace.teisync.proto.client.v1.HistoryEntry

/** One field a change altered: `field`, `before` and `after` (`hasBefore()`/`hasAfter()` false when it had no value). */
public typealias FieldChange = com.teispace.teisync.proto.client.v1.FieldChange

/**
 * What an undo did ([TeisyncClient.undo]): `undone`, the new change (`changeId`, empty when nothing was put back or in a
 * local space), `space` and what it left alone (`skippedList`).
 */
public typealias Undone = com.teispace.teisync.proto.client.v1.UndoReply

/**
 * A record or field an undo left alone: `collection`, `id`, `field` (`hasField()` false for the record itself) and
 * `reason` (`changed_since`, `cant_go_back`, `in_trash` or `expired`).
 */
public typealias UndoSkip = com.teispace.teisync.proto.client.v1.UndoSkip

/**
 * A deleted record that can still be restored ([TeisyncClient.trash]): `collection`, `row`, `deletedMs` and `expiresMs`
 * (`hasExpiresMs()` false when its collection keeps Trash until emptied).
 */
public typealias TrashItem = com.teispace.teisync.proto.client.v1.TrashItem

/**
 * A record's signature, checked ([TeisyncClient.verifyRecord]): `status` (only `SIGNATURE_STATUS_INTACT` verifies),
 * `device` and `identity` (the account identity that certified the device; empty unless the signature verifies),
 * `signedMs`, the `signedMap` values by field name, the fields `editedList` since, and the `problem` when invalid.
 */
public typealias RecordSignature = com.teispace.teisync.proto.client.v1.RecordSignature

/** What a record's signature says of it now ([RecordSignature.getStatus]). */
public typealias SignatureStatus = com.teispace.teisync.proto.client.v1.SignatureStatus
/** An open request to link a new device to this account. */
public typealias PendingLink = com.teispace.teisync.proto.client.v1.PendingLink
/** An ask to this account as another account's recovery contact. */
public typealias RecoveryAsk = com.teispace.teisync.proto.client.v1.RecoveryAsk
/** One of this account's devices (`hasRevokedMs()` once revoked). */
public typealias AccountDevice = com.teispace.teisync.proto.client.v1.AccountDevice
/** A sealed payload, opened: the `plaintext`, its `sender` (an account identity key, 32 bytes) and its key `epoch`. */
public typealias Unsealed = com.teispace.teisync.proto.client.v1.OpenSealedReply

/**
 * One message of [TeisyncClient.sendEphemeralHttp]: what to say on a [channel] the schema declares in [space]; [ttlMs]
 * 0 for the channel's own. [atMs] is when the app made it (Unix ms; 0: when sent): it orders the message, so a batch
 * sent again after a failure keeps its place.
 */
public data class EphemeralMessage(
    val space: ByteString,
    val channel: String,
    val value: Value,
    val ttlMs: Int = 0,
    val atMs: Long = 0,
)

/** A link request open on the server: its [id], the [payload] to show as a QR code, and when it lapses. */
public data class LinkRequest(val id: String, val payload: String, val expiresMs: Long)

/** An account's recovery contacts: how many give the key back ([threshold]) and the contacts' identity keys. */
public data class RecoveryContacts(val threshold: Int, val contacts: List<ByteString>, val createdMs: Long)

/** An ask this account began answering as a recovery contact: its [id], the [code] to compare, the [owner] identity. */
public data class RecoveryAskApproval(val id: String, val code: String, val owner: ByteString)

/** A recovery from contacts begun on this device: its [session], how many must answer, the contacts' identity keys. */
public data class ContactRecovery(val session: String, val threshold: Int, val contacts: List<ByteString>)

/** A link request this device began answering: its [id] and the [code] to compare. */
public data class LinkApproval(val id: String, val code: String)

/** A received message's franking ([TeisyncClient.franking]): the sender's commitment and the server's tag. */
public data class Franking(val commitment: ByteString, val tag: ByteString)

/** An account's card: [card] (encoded, to add the account to a space) and its [identity] key (to remove it). */
public typealias AccountCard = AccountCardReply

/**
 * A failed call: a stable [code] and a developer-facing [detail] (for logs, not for people), and [retryAfterMs]: how
 * long the server asked to wait before trying again, in milliseconds, when it said (a rate-limited request's refusal
 * does); 0 otherwise.
 */
public class TeisyncException @JvmOverloads constructor(
    public val code: ErrorCode,
    public val detail: String,
    public val retryAfterMs: Long = 0,
) : Exception("teisync $code: $detail")

/** How the schema text is written. */
public enum class SchemaFormat { TOML, JSON }

/**
 * Turns on files: a local [directory] for staged uploads and the download cache, and the files API's base [url]
 * (`https://sync.example.com`; null for the client's `apiUrl`).
 */
public data class FilesConfig(val directory: String, val url: String? = null)

/** The error in an `ERROR` reply, or an `INTERNAL` one when it doesn't decode. */
internal fun decodeError(data: ByteArray): TeisyncException =
    try {
        val e = ErrorMessage.parseFrom(data)
        TeisyncException(e.code, e.message, e.retryAfterMs)
    } catch (_: InvalidProtocolBufferException) {
        TeisyncException(ErrorCode.ERROR_CODE_INTERNAL, "undecodable error")
    }

/** What the engine reports when it cancels a call or stream itself (the client closed). */
private fun engineCancelled(): CancellationException = CancellationException("teisync: cancelled by the engine")

/**
 * A local database that syncs, run by the teisync engine. Calls are `suspend` functions; [status] and [changes] are
 * [Flow]s. Thread-safe. Opens in the constructor: `path` null keeps it in memory; `serverUrl` (the sync endpoint,
 * `wss://…/v1/sync`) null stays local. `apiUrl` is the server's base URL for its HTTP API
 * (`https://sync.example.com`), needed by private spaces and, unless `files.url` is set, files. `files` turns files
 * on. `accountRoot` (32 bytes) turns private spaces on: keep it in the Android Keystore and pass it at every open;
 * the engine keeps it in memory only. `windowTtlMs` is how long a record from a window stays on the device after no
 * window lists it; null for the engine's default (7 days). `storeKey` (32 bytes) encrypts the database file at rest,
 * applied before any other statement; keep it in the Android Keystore too. The codec comes from the SQLite the engine
 * links (SQLCipher, or SQLite3 Multiple Ciphers in SQLCipher v4 mode); the engine built from this package links plain
 * SQLite for now. Without a codec, opening throws `ERROR_CODE_UNSUPPORTED` rather than write in the clear; a wrong key
 * throws `ERROR_CODE_INVALID`. Ignored when `path` is null. `autoMls` lets an admin's device switch a private space it
 * administers to MLS group keys on its own once the space has more than 200 members; `false` keeps every space on its
 * phase-1 keys, null leaves the engine's default (off: no space moves to MLS on its own).
 * Close it with [close]: calls and streams in flight then end with a [CancellationException].
 *
 * Cancelling the coroutine of a call cancels the call in the engine. Each collection of a Flow opens its own
 * engine stream, asks for one item at a time (one credit per item the collector takes), and cancels the stream
 * when the collector stops.
 */
public class TeisyncClient(
    schema: String,
    format: SchemaFormat = SchemaFormat.TOML,
    path: String? = null,
    token: String = "",
    build: String = "",
    serverUrl: String? = null,
    apiUrl: String? = null,
    files: FilesConfig? = null,
    accountRoot: ByteString? = null,
    windowTtlMs: Long? = null,
    storeKey: ByteString? = null,
    autoMls: Boolean? = null,
) : AutoCloseable {
    /** Readers are native calls on the handle; [close] takes the write side so it never frees it under them. */
    private val lock = ReentrantReadWriteLock()
    private var handle: Long = 0

    /** This device's id (16 bytes). */
    public val deviceId: ByteString

    init {
        val abi = NativeBridge.abiVersion()
        if (abi != NativeBridge.ABI_VERSION) {
            throw TeisyncException(
                ErrorCode.ERROR_CODE_UNSUPPORTED,
                "engine ABI $abi, expected ${NativeBridge.ABI_VERSION}",
            )
        }
        val request = openRequest {
            this.schema = schema
            schemaFormat = if (format == SchemaFormat.JSON) SchemaFormatMessage.SCHEMA_FORMAT_JSON else SchemaFormatMessage.SCHEMA_FORMAT_TOML
            this.path = path.orEmpty()
            this.token = token
            this.build = build
            this.serverUrl = serverUrl.orEmpty()
            this.apiUrl = apiUrl.orEmpty()
            if (files != null) {
                this.files = filesConfig {
                    url = files.url.orEmpty()
                    dir = files.directory
                }
            }
            this.accountRoot = accountRoot ?: ByteString.EMPTY
            if (windowTtlMs != null) this.windowTtlMs = windowTtlMs
            this.storeKey = storeKey ?: ByteString.EMPTY
            if (autoMls != null) this.autoMls = autoMls
        }
        val out = LongArray(1)
        val reply = NativeBridge.open(request.toByteArray(), out)
        if (out[0] == 0L) throw decodeError(reply)
        handle = out[0]
        deviceId = try {
            OpenReply.parseFrom(reply).deviceId
        } catch (_: InvalidProtocolBufferException) {
            ByteString.EMPTY
        }
    }

    public companion object {
        /** The engine library's version. */
        @JvmStatic
        public val version: String
            get() = NativeBridge.version()

        /**
         * Opens a push with a [bundle] the app exported ([noticeBundle]), without the app's database: on a throwaway
         * in-memory engine with no file, no account and no network, for a process that doesn't run the client.
         * [push] is the push as JSON ([pushJson] for FCM's `RemoteMessage.data`); [label], [context] and [signLabel]
         * are the sender's. Fails as the instance [openPush]; NOT_FOUND means the bundle is older than the push (the
         * app exports again when it next syncs).
         */
        public suspend fun openPush(
            bundle: ByteString,
            push: ByteArray,
            label: String,
            context: ByteString = ByteString.EMPTY,
            signLabel: String = "",
        ): PushNotice {
            if (bundle.isEmpty) throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "open pushes here with a bundle")
            return TeisyncClient("version = 1").use { scratch ->
                scratch.openPushWith(bundle, push, label, context, signLabel)
            }
        }

        /** FCM's `RemoteMessage.data` as the JSON [openPush] reads. */
        @JvmStatic
        public fun pushJson(data: Map<String, String>): ByteArray {
            val out = StringBuilder("{")
            data.entries.forEachIndexed { i, (k, v) ->
                if (i > 0) out.append(',')
                jsonString(out, k)
                out.append(':')
                jsonString(out, v)
            }
            return out.append('}').toString().toByteArray(Charsets.UTF_8)
        }

        private fun jsonString(out: StringBuilder, s: String) {
            out.append('"')
            for (c in s) {
                when {
                    c == '"' -> out.append("\\\"")
                    c == '\\' -> out.append("\\\\")
                    c < ' ' -> out.append("\\u%04x".format(c.code))
                    else -> out.append(c)
                }
            }
            out.append('"')
        }
    }

    /** Closes the engine; calls and streams in flight end with a [CancellationException]. Idempotent. */
    override fun close() {
        // Waits for native calls in flight, then hides the handle; the engine closes outside the lock so its last
        // callbacks never wait on it.
        val h = lock.write {
            val h = handle
            handle = 0
            h
        }
        if (h != 0L) NativeBridge.close(h)
    }

    /** Runs [block] with the live handle, or throws when the client is closed. */
    private inline fun <T> live(block: (Long) -> T): T =
        lock.read {
            val h = handle
            if (h == 0L) throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "the client is closed")
            block(h)
        }

    /** Runs [block] with the live handle; does nothing when the client is closed. */
    private inline fun ifOpen(block: (Long) -> Unit) {
        lock.read {
            val h = handle
            if (h != 0L) block(h)
        }
    }

    private fun cancel(id: Long) = ifOpen { NativeBridge.cancel(it, id) }

    /** Whether [close] has run. */
    private val closed: Boolean get() = lock.read { handle == 0L }

    /** Runs one unary method and returns the encoded reply. */
    internal suspend fun call(method: Method, request: MessageLite): ByteArray {
        val body = request.toByteArray()
        return suspendCancellableCoroutine { cont ->
            val id = live { h ->
                NativeBridge.call(h, method.number, body) { status, data ->
                    when (status) {
                        Status.OK -> cont.resume(data)
                        Status.ERROR -> cont.resumeWithException(decodeError(data))
                        else -> cont.resumeWithException(engineCancelled())
                    }
                }
            }
            if (id == 0L) {
                cont.resumeWithException(TeisyncException(ErrorCode.ERROR_CODE_INTERNAL, "the call could not start"))
            } else {
                cont.invokeOnCancellation { cancel(id) }
            }
        }
    }

    /** A stream: one engine stream per collection, one credit per item, cancelled when collection stops. */
    internal fun <T> stream(method: Method, request: MessageLite, decode: (ByteArray) -> T): Flow<T> = flow {
        val body = request.toByteArray()
        // Holds at most one item (one credit at a time) and the last status.
        val events = Channel<Pair<Int, ByteArray>>(Channel.UNLIMITED)
        val id = live { h -> NativeBridge.streamOpen(h, method.number, body) { s, d -> events.trySend(s to d) } }
        if (id == 0L) throw TeisyncException(ErrorCode.ERROR_CODE_INTERNAL, "the stream could not open")
        try {
            while (true) {
                ifOpen { NativeBridge.streamCredit(it, id, 1) }
                val (status, data) = events.receive()
                when (status) {
                    Status.ITEM -> emit(decode(data))
                    Status.END -> break
                    Status.ERROR -> throw decodeError(data)
                    else -> throw engineCancelled()
                }
            }
        } finally {
            // A no-op when the stream already ended.
            cancel(id)
        }
    }

    // Methods

    /** Starts syncing. */
    public suspend fun start() {
        call(Method.METHOD_START, startRequest {})
    }

    /** Stops syncing; local reads and writes keep working. */
    public suspend fun stop() {
        call(Method.METHOD_STOP, stopRequest {})
    }

    /** Replaces the sign-in token (used from the next handshake). */
    public suspend fun setToken(token: String) {
        call(Method.METHOD_SET_TOKEN, setTokenRequest { this.token = token })
    }

    /**
     * Writes [ops] in one local transaction, with an optional [mutation] intent; the change syncs in the background.
     * A change refused because it points at a record of a later change goes again under a new id: match by record, or
     * read [pending] and [couldntSync] afresh before acting on ids.
     */
    public suspend fun write(space: ByteString, ops: List<WriteOp>, mutation: MutationCall? = null): WriteReply {
        val request = writeRequest {
            this.space = space
            this.ops += ops
            if (mutation != null) this.mutation = mutation
        }
        return WriteReply.parseFrom(call(Method.METHOD_WRITE, request))
    }

    /** A record (also when in Trash), or null. */
    public suspend fun get(space: ByteString, collection: String, id: ByteString): Row? {
        val request = getRequest {
            this.space = space
            this.collection = collection
            this.id = id
        }
        val reply = GetReply.parseFrom(call(Method.METHOD_GET, request))
        return if (reply.hasRow()) reply.row else null
    }

    /** A collection's records in a space, oldest first; [trash] lists deleted ones instead. */
    public suspend fun list(space: ByteString, collection: String, trash: Boolean = false): List<Row> {
        val request = listRequest {
            this.space = space
            this.collection = collection
            this.trash = trash
        }
        return ListReply.parseFrom(call(Method.METHOD_LIST, request)).rowsList
    }

    /** A kv entry's value, or null. */
    public suspend fun kvGet(space: ByteString, collection: String, key: ByteString): Value? {
        val request = kvGetRequest {
            this.space = space
            this.collection = collection
            this.key = key
        }
        val reply = KvGetReply.parseFrom(call(Method.METHOD_KV_GET, request))
        return if (reply.hasValue()) reply.value else null
    }

    /** Runs read-only SQL over the typed tables (`c_<collection>`); one list of values per result row. */
    public suspend fun query(sql: String, args: List<Value> = emptyList()): List<List<Value>> {
        val request = queryRequest {
            this.sql = sql
            this.args += args
        }
        return QueryReply.parseFrom(call(Method.METHOD_QUERY, request)).rowsList.map { it.valuesList }
    }

    /**
     * The sync status: the current one first, then each change (coalesced while the collector is busy).
     * `SYNC_STATUS_REVOKED`: this device was removed from its account. Sync stays off for good and the data stays:
     * tell the person, and when the app chooses, [wipe] and remove the account root key and the sign-in from the
     * Keystore.
     */
    public fun status(): Flow<SyncStatus> =
        stream(Method.METHOD_STATUS, statusRequest {}) { StatusItem.parseFrom(it).status }

    /** What changed, after every local write and every applied server batch. */
    public fun changes(): Flow<ChangesItem> =
        stream(Method.METHOD_CHANGES, changesRequest {}) { ChangesItem.parseFrom(it) }

    // Live reads

    /**
     * A live list for a screen: a collection's records in a space ([list]) now, then again each time a change touches
     * that collection there and the list is different. A collector that falls behind gets the newest list, not every
     * one in between. Cancelling the collector stops it; closing the client ends it with a [CancellationException],
     * as [changes] does.
     */
    public fun observeList(space: ByteString, collection: String, trash: Boolean = false): Flow<List<Row>> =
        observing({ item -> item.recordsList.any { it.space == space && it.collection == collection } }) {
            list(space, collection, trash)
        }

    /**
     * A live record for a detail screen: [get] now, then again each time a change touches that record and it is
     * different (null once it is gone; a deleted record is still returned, see `hasDeleted()`). Ends as [observeList]
     * does.
     */
    public fun observeRecord(space: ByteString, collection: String, id: ByteString): Flow<Row?> =
        observing({ item ->
            item.recordsList.any { it.space == space && it.collection == collection && it.idsList.contains(id) }
        }) {
            get(space, collection, id)
        }

    /**
     * A live query: [query] now, then again each time a change touches one of [collections] (table or kv, by name, in
     * any space) and the rows are different. Name every collection the SQL reads: the SQL itself is not parsed. Ends
     * as [observeList] does.
     */
    public fun observeQuery(
        sql: String,
        args: List<Value> = emptyList(),
        collections: Set<String>,
    ): Flow<List<List<Value>>> = observe(collections) { query(sql, args) }

    /**
     * Any read made live: [read] now, then again each time a change touches one of [collections] (table or kv, by
     * name; only in [space] when given) and its result is different. For reads the other `observe` methods don't
     * cover, such as several reads combined into one UI state. Ends as [observeList] does.
     */
    public fun <T> observe(collections: Set<String>, space: ByteString? = null, read: suspend () -> T): Flow<T> {
        val named = { t: Touched -> t.collection in collections && (space == null || t.space == space) }
        return observing({ item -> item.recordsList.any(named) || item.kvList.any(named) }, read = read)
    }

    /**
     * Where sync stands ([syncInfo]) now, then again each time it is different: read again when the status changes
     * and when what waits to reach the server moves (a write, the server taking or refusing a change, an upload
     * finishing). For an offline badge or a settings screen. Ends as [observeList] does.
     */
    public fun observeSyncInfo(): Flow<SyncInfo> = observing({ it.outbox }, onStatus = true) { syncInfo() }

    /**
     * A record's open conflicts ([conflicts]) now, then again each time a change touches that record and they are
     * different, for a "pick one" view. Ends as [observeList] does.
     */
    public fun observeConflicts(space: ByteString, collection: String, id: ByteString): Flow<List<Conflict>> =
        observing({ item ->
            item.recordsList.any { it.space == space && it.collection == collection && it.idsList.contains(id) }
        }) {
            conflicts(space, collection, id)
        }

    /**
     * Reads now, then after each change [touches] matches (or after the change stream lagged), and with [onStatus]
     * after each status, emitting only new results. The streams open before the first read, so a write between the
     * two is not missed, and what arrives during a read is coalesced into one more read.
     */
    private fun <T> observing(
        touches: (ChangesItem) -> Boolean,
        onStatus: Boolean = false,
        read: suspend () -> T,
    ): Flow<T> = channelFlow {
        // Holds at most one pending "read again", however many changes arrive meanwhile.
        val dirty = Channel<Unit>(Channel.CONFLATED)
        if (onStatus) {
            // Closing the client cancels this one; the changes stream, closed with it, ends the reads.
            launch(start = CoroutineStart.UNDISPATCHED) { status().collect { dirty.trySend(Unit) } }
        }
        // Undispatched, the engine stream is open (and has asked for its first item) before the first read.
        launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                changes().collect { if (it.lagged || touches(it)) dirty.trySend(Unit) }
                dirty.close()
            } catch (e: Throwable) {
                // The client closed (a CancellationException) or the stream failed: the reads end with it.
                dirty.close(e)
                throw e
            }
        }
        // A read that fails because the client closed (with a re-read still pending, or mid-read) ends the flow the
        // way the changes stream does, not with the read's error.
        suspend fun readOrEnd(): T =
            try {
                read()
            } catch (e: TeisyncException) {
                if (closed) throw engineCancelled() else throw e
            }
        var last = readOrEnd()
        send(last)
        for (signal in dirty) {
            val now = readOrEnd()
            if (now != last) {
                last = now
                send(now)
            }
        }
    }.conflate()

    /**
     * Other devices' ephemeral messages as they arrive (a message without a value: that device left). An item with
     * `lagged` set means the collector fell behind and messages were dropped.
     */
    public fun ephemeral(): Flow<EphemeralItem> =
        stream(Method.METHOD_EPHEMERAL, ephemeralRequest {}) { EphemeralItem.parseFrom(it) }

    // Ephemeral channels

    /**
     * Sends an ephemeral message on a [channel] the schema declares (presence, typing, live location) to the space's
     * connected members. Never stored, sealed in private spaces, dropped when offline (it would be stale). [ttlMs] 0
     * uses the channel's own. The server enforces the channel's size and rate.
     */
    public suspend fun send(space: ByteString, channel: String, value: Value, ttlMs: Int = 0) {
        val request = sendRequest {
            this.space = space
            this.channel = channel
            this.value = value
            this.ttlMs = ttlMs
        }
        call(Method.METHOD_SEND, request)
    }

    /**
     * Sends a batch of ephemeral messages over HTTP, for an app the system keeps in the background, where it can't hold
     * the connection open (live location from a phone in a pocket). Needs `apiUrl` and a token bound to this device (a
     * server-issued session's). Messages in a private space are sealed here; one this device has no key for yet is
     * refused without being sent. Only the newest message per space and channel goes (the others are superseded) and
     * counts against the channel's rate. Answers one result per message, in order; throws when the request as a whole
     * failed (the network, the token), so the batch can be sent again.
     */
    public suspend fun sendEphemeralHttp(messages: List<EphemeralMessage>): List<EphemeralPublished> {
        val request = sendEphemeralHttpRequest {
            this.messages += messages.map { m ->
                sendRequest {
                    space = m.space
                    channel = m.channel
                    value = m.value
                    ttlMs = m.ttlMs
                    atMs = m.atMs
                }
            }
        }
        return SendEphemeralHttpReply.parseFrom(call(Method.METHOD_SEND_EPHEMERAL_HTTP, request)).resultsList
    }

    /**
     * Watches an ephemeral [channel] while it is on screen (a map that is open): the devices sending on it learn
     * someone watches, through [watchers] on theirs, and can send more often. Told to the server now and on every
     * connection. Each call is ended by one [unwatch]; the last one stops watching.
     */
    public suspend fun watch(space: ByteString, channel: String) {
        call(Method.METHOD_WATCH, watchRequest {
            this.space = space
            this.channel = channel
        })
    }

    /** Ends one [watch] of the [channel]. */
    public suspend fun unwatch(space: ByteString, channel: String) {
        call(Method.METHOD_UNWATCH, unwatchRequest {
            this.space = space
            this.channel = channel
        })
    }

    /**
     * How many other devices watch [channel] in [space], as the server last told this device after it sent there (on
     * the connection, or in [sendEphemeralHttp]'s answers); null before that. On the connection a change arrives within
     * a few seconds. Lets a phone send its location less often while nobody looks.
     */
    public suspend fun watchers(space: ByteString, channel: String): Int? {
        val request = watchersRequest {
            this.space = space
            this.channel = channel
        }
        val reply = WatchersReply.parseFrom(call(Method.METHOD_WATCHERS, request))
        return if (reply.hasWatchers()) reply.watchers else null
    }

    /** Who is present in [space] on [channel] now: each device's latest unexpired message, newest first. */
    public suspend fun presence(space: ByteString, channel: String): List<Ephemeral> {
        val request = presenceRequest {
            this.space = space
            this.channel = channel
        }
        return PresenceReply.parseFrom(call(Method.METHOD_PRESENCE, request)).messagesList
    }

    // Account and grants

    /**
     * The spaces this account belongs to, with kind, mode, status and role, as of the last connection; offline too.
     * Read it again when [status] turns live.
     */
    public suspend fun spaces(): List<SpaceGrant> =
        SpacesReply.parseFrom(call(Method.METHOD_SPACES, spacesRequest {})).spacesList

    /** The signed-in account (16 bytes), once the server has told it (after the first connection), else null. */
    public suspend fun account(): ByteString? {
        val account = AccountReply.parseFrom(call(Method.METHOD_ACCOUNT, accountRequest {})).account
        return if (account.isEmpty) null else account
    }

    // Recovery

    /** A new random recovery code, as the user writes it down (`XXXX-XXXX-…`). Show it once and never keep it. */
    public suspend fun newRecoveryCode(): String =
        RecoveryCodeReply.parseFrom(call(Method.METHOD_NEW_RECOVERY_CODE, newRecoveryCodeRequest {})).code

    /**
     * Reads a code the user typed (case, spaces and dashes don't matter) and returns it as written down; throws
     * `ERROR_CODE_INVALID` when it isn't a code.
     */
    public suspend fun parseRecoveryCode(text: String): String =
        RecoveryCodeReply.parseFrom(call(Method.METHOD_PARSE_RECOVERY_CODE, parseRecoveryCodeRequest { this.text = text })).code

    /**
     * Stores this account's root key on the server sealed under [code], so a new device can get the account back with
     * [recover]. Saving again with a new code replaces the old one. Needs the network, `accountRoot` and `apiUrl`.
     */
    public suspend fun saveRecovery(code: String) {
        call(Method.METHOD_SAVE_RECOVERY, saveRecoveryRequest { this.code = code })
    }

    /**
     * Gets an account back on a new device: fetches the recovery envelope of the account [token] signs in as, from
     * [url] (null for `apiUrl`), and opens it with [code]. Returns the account root key (32 bytes): keep it in the
     * Android Keystore and open the client again with it. Throws `ERROR_CODE_NOT_FOUND` when the account saved none.
     */
    public suspend fun recover(code: String, token: String, url: String? = null): ByteString {
        val request = recoverRequest {
            this.code = code
            this.token = token
            this.url = url.orEmpty()
        }
        return RecoverReply.parseFrom(call(Method.METHOD_RECOVER, request)).accountRoot
    }

    /** The PRF input to ask a passkey to evaluate (WebAuthn `prf.eval.first`, 32 bytes), the same for every account. */
    public suspend fun passkeyPrfInput(): ByteString =
        PasskeyPrfInputReply.parseFrom(call(Method.METHOD_PASSKEY_PRF_INPUT, passkeyPrfInputRequest {})).input

    /** A credential's ref on the server (32 bytes), to match [passkeyWraps] with the app's passkeys. */
    public suspend fun passkeyRef(credentialId: ByteString): ByteString =
        PasskeyRefReply.parseFrom(call(Method.METHOD_PASSKEY_REF, passkeyRefRequest { this.credentialId = credentialId })).ref

    /**
     * Stores this account's root key on the server sealed under a passkey: [prf] is the PRF output (32 bytes) of the
     * passkey [credentialId] for [passkeyPrfInput], so [recoverWithPasskey] gets the account back on a new device
     * signing in with it. One wrap per credential, at most 16 per account. Needs the network, `accountRoot` and
     * `apiUrl`.
     */
    public suspend fun savePasskeyWrap(credentialId: ByteString, prf: ByteString) {
        call(Method.METHOD_SAVE_PASSKEY_WRAP, savePasskeyWrapRequest {
            this.credentialId = credentialId
            this.prf = prf
        })
    }

    /** The refs of the credentials this account keeps a passkey wrap for. Needs the network. */
    public suspend fun passkeyWraps(): List<ByteString> =
        PasskeyWrapsReply.parseFrom(call(Method.METHOD_PASSKEY_WRAPS, passkeyWrapsRequest {})).credentialsList

    /**
     * Removes this account's passkey wrap for [credential], a ref as [passkeyWraps] lists it or [passkeyRef] makes it.
     * Returns whether there was one. Needs the network.
     */
    public suspend fun deletePasskeyWrap(credential: ByteString): Boolean =
        DeletePasskeyWrapReply.parseFrom(
            call(Method.METHOD_DELETE_PASSKEY_WRAP, deletePasskeyWrapRequest { this.credential = credential }),
        ).existed

    /**
     * Gets an account back on a new device with the passkey [credentialId] the user just signed in with, and its PRF
     * output [prf]. Returns the account root key (32 bytes). Throws `ERROR_CODE_NOT_FOUND` when the account saved no
     * wrap for that credential, and an error when the PRF output differs.
     */
    public suspend fun recoverWithPasskey(
        credentialId: ByteString,
        prf: ByteString,
        token: String,
        url: String? = null,
    ): ByteString {
        val request = recoverWithPasskeyRequest {
            this.credentialId = credentialId
            this.prf = prf
            this.token = token
            this.url = url.orEmpty()
        }
        return RecoverReply.parseFrom(call(Method.METHOD_RECOVER_WITH_PASSKEY, request)).accountRoot
    }

    /**
     * Whether the account [token] signs in as already has keys (a device of it registered its card), asked at [url]
     * (null for `apiUrl`) before this device holds any: on a new phone, offer [recover] or [linkRequest] when it has,
     * and make new keys when it hasn't. Reveals nothing else about the account.
     */
    public suspend fun accountHasKeys(token: String, url: String? = null): Boolean {
        val request = accountHasKeysRequest {
            this.token = token
            this.url = url.orEmpty()
        }
        return AccountHasKeysReply.parseFrom(call(Method.METHOD_ACCOUNT_HAS_KEYS, request)).keys
    }

    // Devices

    /**
     * Asks, on a new device, to link it to the account [token] signs in as, from a device that already holds the
     * account's keys. Then call [linkCode] and [linkFinish]. Throws `ERROR_CODE_NOT_FOUND` when the account has no
     * device yet and `ERROR_CODE_QUOTA` past three open requests.
     */
    public suspend fun linkRequest(token: String, url: String? = null): LinkRequest {
        val request = linkRequestRequest {
            this.token = token
            this.url = url.orEmpty()
        }
        val reply = LinkRequestReply.parseFrom(call(Method.METHOD_LINK_REQUEST, request))
        return LinkRequest(reply.id, reply.payload, reply.expiresMs)
    }

    /**
     * Waits for a trusted device to begin answering and returns the six digits to show; the user checks the trusted
     * device shows the same. Throws `ERROR_CODE_NOT_FOUND` when the request lapsed or was turned down.
     */
    public suspend fun linkCode(id: String): String =
        LinkCodeReply.parseFrom(call(Method.METHOD_LINK_CODE, linkCodeRequest { this.id = id })).code

    /**
     * Waits for the trusted device's approval and returns the account root key (32 bytes): keep it in the Android
     * Keystore and open the client again with it.
     */
    public suspend fun linkFinish(id: String): ByteString =
        LinkFinishReply.parseFrom(call(Method.METHOD_LINK_FINISH, linkFinishRequest { this.id = id })).accountRoot

    /** Ends this device's link request. */
    public suspend fun linkCancel(id: String) {
        call(Method.METHOD_LINK_CANCEL, linkCancelRequest { this.id = id })
    }

    /** The open requests to link a new device to this account, oldest first. */
    public suspend fun linkRequests(): List<PendingLink> =
        LinkRequestsReply.parseFrom(call(Method.METHOD_LINK_REQUESTS, linkRequestsRequest {})).linksList

    /**
     * Begins answering a link request (its id, or the payload scanned from the new device's QR code), waits for the
     * new device and returns the code to compare. Show it and ask whether the new device shows the same: then
     * [linkApprove], else [linkDeny]. Throws `ERROR_CODE_CONFLICT` when another device began answering first.
     */
    public suspend fun linkBegin(request: String): LinkApproval {
        val reply = LinkBeginReply.parseFrom(call(Method.METHOD_LINK_BEGIN, linkBeginRequest { this.request = request }))
        return LinkApproval(reply.id, reply.code)
    }

    /** Hands the account's keys to the new device, sealed to it and signed by this account, after the user confirmed the codes match. */
    public suspend fun linkApprove(id: String) {
        call(Method.METHOD_LINK_APPROVE, linkApproveRequest { this.id = id })
    }

    /** Turns a link request down: it ends, and the new device's wait fails. */
    public suspend fun linkDeny(id: String) {
        call(Method.METHOD_LINK_DENY, linkDenyRequest { this.id = id })
    }

    /**
     * Moves the account to the new phone a link this device approved ([linkApprove]), and takes this device out of it
     * (design §7.4): waits up to [waitMs] for the new device to sign in with the keys (the one device that joined
     * since [linkBegin]), grants it the account's current box key when it has none (so it reads every private space's
     * history), then removes this device on the server; the new device moves the account's keys on. Returns the new
     * device's id (`device`, 16 bytes) and whether this device saw it move the keys on (`rekeyed`; when false, keep
     * the new phone online and signed in a while). Throws INVALID for a link begun but not approved, while changes or
     * uploads haven't reached the server (let them sync, or discard them, first), when more than one device joined
     * meanwhile (revoke the one that isn't the new phone), or when the new device doesn't sign in in time (this
     * device stays in the account; call it again), and NOT_FOUND for a link this client didn't begin. Writes that
     * would sync are refused from the start until it fails, or for good once it succeeded. Afterwards sync stops:
     * [wipe], then remove the account root key and the sign-in from the Keystore. Needs the network.
     */
    public suspend fun handOver(linkId: String, waitMs: Long = 60_000): HandOverReply {
        if (waitMs < 0) throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "waitMs must be 0 or more")
        return HandOverReply.parseFrom(
            call(
                Method.METHOD_HAND_OVER,
                handOverRequest {
                    this.id = linkId
                    this.waitMs = waitMs
                },
            ),
        )
    }

    /**
     * Splits this account's root key among recovery contacts: the [cards] of 2 to 8 accounts the user trusts
     * ([accountCard]), any [threshold] of whom (at least 2) give the key back to a new device of this account when
     * every device and the recovery code are lost; fewer learn nothing. Replaces the contacts saved before.
     */
    public suspend fun saveRecoveryContacts(cards: List<ByteString>, threshold: Int) {
        val request = saveRecoveryContactsRequest {
            this.cards += cards
            this.threshold = threshold
        }
        call(Method.METHOD_SAVE_RECOVERY_CONTACTS, request)
    }

    /** This account's recovery contacts as saved; null when it keeps none. */
    public suspend fun recoveryContacts(): RecoveryContacts? {
        val reply = RecoveryContactsReply.parseFrom(call(Method.METHOD_RECOVERY_CONTACTS, recoveryContactsRequest {}))
        return if (reply.present) RecoveryContacts(reply.threshold, reply.contactsList, reply.createdMs) else null
    }

    /** Forgets this account's recovery contacts; false when it kept none. */
    public suspend fun deleteRecoveryContacts(): Boolean =
        DeleteRecoveryContactsReply.parseFrom(
            call(Method.METHOD_DELETE_RECOVERY_CONTACTS, deleteRecoveryContactsRequest {}),
        ).existed

    /** The open asks to this account as another account's recovery contact. */
    public suspend fun recoveryAsks(): List<RecoveryAsk> =
        RecoveryAsksReply.parseFrom(call(Method.METHOD_RECOVERY_ASKS, recoveryAsksRequest {})).asksList

    /**
     * Begins answering an ask, waits for the asking device and returns the code to compare. Approve
     * ([recoveryAskApprove]) only when the account's owner, on a call with this user (never through the app), reads
     * the same digits; otherwise [recoveryAskDeny].
     */
    public suspend fun recoveryAskBegin(id: String): RecoveryAskApproval {
        val reply =
            RecoveryAskBeginReply.parseFrom(call(Method.METHOD_RECOVERY_ASK_BEGIN, recoveryAskBeginRequest { this.id = id }))
        return RecoveryAskApproval(reply.id, reply.code, reply.ownerIdentity)
    }

    /** Hands this account's share to the asking device, sealed to it and signed by this account. */
    public suspend fun recoveryAskApprove(id: String) {
        call(Method.METHOD_RECOVERY_ASK_APPROVE, recoveryAskApproveRequest { this.id = id })
    }

    /** Turns an ask down: it ends, and the asking device gets nothing from this account. */
    public suspend fun recoveryAskDeny(id: String) {
        call(Method.METHOD_RECOVERY_ASK_DENY, recoveryAskDenyRequest { this.id = id })
    }

    /**
     * Starts getting the account [token] signs in as back from its recovery contacts, on a new device with no key.
     * Then, for each contact the user calls: [contactRecoveryAsk], [contactRecoveryCode] (read the digits to the
     * contact), [contactRecoveryCollect]; then [contactRecoveryFinish]. Throws NOT_FOUND when the account keeps none.
     */
    public suspend fun contactRecoveryStart(token: String, url: String? = null): ContactRecovery {
        val request = contactRecoveryStartRequest {
            this.token = token
            this.url = url.orEmpty()
        }
        val reply = ContactRecoveryStartReply.parseFrom(call(Method.METHOD_CONTACT_RECOVERY_START, request))
        return ContactRecovery(reply.session, reply.threshold, reply.contactsList)
    }

    /** Asks one [contact] (its identity key) for its share; returns the ask's id. */
    public suspend fun contactRecoveryAsk(session: String, contact: ByteString): String {
        val request = contactRecoveryAskRequest {
            this.session = session
            this.contact = contact
        }
        return ContactRecoveryAskReply.parseFrom(call(Method.METHOD_CONTACT_RECOVERY_ASK, request)).id
    }

    /** Waits for the contact to begin answering; returns the six digits to read to it. */
    public suspend fun contactRecoveryCode(session: String, id: String): String {
        val request = contactRecoveryCodeRequest {
            this.session = session
            this.id = id
        }
        return ContactRecoveryCodeReply.parseFrom(call(Method.METHOD_CONTACT_RECOVERY_CODE, request)).code
    }

    /** Waits for the contact's approval and keeps its share; returns how many shares this device holds. */
    public suspend fun contactRecoveryCollect(session: String, id: String): Int {
        val request = contactRecoveryCollectRequest {
            this.session = session
            this.id = id
        }
        return ContactRecoveryCollectReply.parseFrom(call(Method.METHOD_CONTACT_RECOVERY_COLLECT, request)).collected
    }

    /**
     * The account root key (32 bytes), rebuilt from the shares collected: keep it in the Keystore, open the client
     * again with it, and save a new recovery code.
     */
    public suspend fun contactRecoveryFinish(session: String): ByteString {
        val request = contactRecoveryFinishRequest { this.session = session }
        return RecoverReply.parseFrom(call(Method.METHOD_CONTACT_RECOVERY_FINISH, request)).accountRoot
    }

    /** Ends the asks still open and forgets the recovery. */
    public suspend fun contactRecoveryCancel(session: String) {
        call(Method.METHOD_CONTACT_RECOVERY_CANCEL, contactRecoveryCancelRequest { this.session = session })
    }

    /** This account's devices as the server lists them, oldest first, revoked ones included. */
    public suspend fun devices(): List<AccountDevice> =
        DevicesReply.parseFrom(call(Method.METHOD_DEVICES, devicesRequest {})).devicesList

    /**
     * Revokes one of this account's devices (a lost phone) and moves the account's keys on: it can't read anything
     * written from now on, and history stays readable on the devices that remain. Not this device. On
     * `ERROR_CODE_CONFLICT` the device is removed already, and only a private space that can't take its new key yet is
     * left: that follows by itself, so the call needn't be repeated.
     */
    public suspend fun revokeDevice(device: ByteString) {
        call(Method.METHOD_REVOKE_DEVICE, revokeDeviceRequest { this.device = device })
    }

    /**
     * Locks everything (design §7.3): moves this account to a new root key, so a lost device that kept the old one
     * can't act as the account or read anything written from now on. The devices in [keep] (as [devices] lists them)
     * get the new key and take it with [adoptAccountChange]; every other device is removed, and every recovery
     * envelope and passkey wrap deleted. This device is always kept. Returns the new account root key (32 bytes):
     * keep it in the Keystore and open the client again with it; this client stops. Save a new recovery code
     * afterwards.
     */
    public suspend fun rotateAccount(keep: List<ByteString>): ByteString =
        RecoverReply.parseFrom(call(Method.METHOD_ROTATE_ACCOUNT, rotateAccountRequest { this.keep.addAll(keep) })).accountRoot

    /**
     * Starts the account [token] signs in as fresh when every device and the recovery code are lost: a new root key,
     * and the server at [url] (null for `apiUrl`) re-pins the account to it on the sign-in alone. Every device is
     * removed and every recovery envelope and passkey wrap deleted; members of its private spaces see an unsigned
     * [IdentityChange], and an admin re-adds the new card. Ask the identity provider for a step-up first. Returns the
     * new account root key (32 bytes): keep it in the Keystore, open the client with it and save a new recovery code.
     * Throws `ERROR_CODE_NOT_FOUND` when the account has no keys yet.
     */
    public suspend fun resetAccount(token: String, url: String? = null): ByteString {
        val request = resetAccountRequest {
            this.token = token
            this.url = url.orEmpty()
        }
        return RecoverReply.parseFrom(call(Method.METHOD_RESET_ACCOUNT, request)).accountRoot
    }

    /**
     * Takes the account's new root key after another of its devices locked everything and kept this one: null when
     * there is nothing to take. When it returns a key, keep it in the Keystore and open the client again with it; this
     * client stops. Call it when the app starts.
     */
    public suspend fun adoptAccountChange(): ByteString? =
        AdoptAccountChangeReply.parseFrom(call(Method.METHOD_ADOPT_ACCOUNT_CHANGE, adoptAccountChangeRequest {}))
            .accountRoot
            .takeUnless { it.isEmpty }

    // Outbox

    /** The changes waiting to upload, oldest first within each space: [space] null for every space, [limit] per space (0 for all). */
    public suspend fun pending(space: ByteString? = null, limit: Int = 0): List<LocalChange> {
        val request = pendingRequest {
            this.space = space ?: ByteString.EMPTY
            this.limit = limit
        }
        return PendingReply.parseFrom(call(Method.METHOD_PENDING, request)).changesList
    }

    /** The changes the server refused for good, with its code and reason. */
    public suspend fun couldntSync(): List<CouldntSync> =
        CouldntSyncReply.parseFrom(call(Method.METHOD_COULDNT_SYNC, couldntSyncRequest {})).changesList

    /**
     * The spaces this device dropped because the account lost access to them (it left, was removed or banned, or the
     * space was deleted), oldest first, so the app can tell the person; `couldntSync` counts the changes made here that
     * went to [couldntSync] with it. [changes] names them in `leftSpacesList` as it happens; this list keeps them until
     * [dismissLeftSpaces], or until the account is back in the space (which then syncs from the start). A space that is
     * only read-only, frozen or archived is still the account's and keeps its data. Local.
     */
    public suspend fun leftSpaces(): List<LeftSpace> =
        LeftSpacesReply.parseFrom(call(Method.METHOD_LEFT_SPACES, leftSpacesRequest {})).spacesList

    /** Takes [spaces] off [leftSpaces] once the app has told the person. Local. */
    public suspend fun dismissLeftSpaces(spaces: List<ByteString>) {
        call(Method.METHOD_DISMISS_LEFT_SPACES, dismissLeftSpacesRequest { this.spaces.addAll(spaces) })
    }

    /**
     * Where sync stands, for an offline badge or a settings screen: the status, what waits to reach the server, what
     * it refused, and why sync last stopped working. Local. [observeSyncInfo] keeps it current.
     */
    public suspend fun syncInfo(): SyncInfo = SyncInfoReply.parseFrom(call(Method.METHOD_SYNC_INFO, syncInfoRequest {}))

    /**
     * A record's open conflicts: `review` fields with values written concurrently waiting beside the one shown, for a
     * "pick one" UI (empty when none). Settle one with a resolve op. Local.
     */
    public suspend fun conflicts(space: ByteString, collection: String, id: ByteString): List<Conflict> {
        val request = conflictsRequest {
            this.space = space
            this.collection = collection
            this.id = id
        }
        return ConflictsReply.parseFrom(call(Method.METHOD_CONFLICTS, request)).conflictsList
    }

    /** The records (ids) of a collection in a space with open conflicts, oldest first; Trash left out. Local. */
    public suspend fun conflicted(space: ByteString, collection: String): List<ByteString> {
        val request = conflictedRequest {
            this.space = space
            this.collection = collection
        }
        return ConflictedReply.parseFrom(call(Method.METHOD_CONFLICTED, request)).idsList
    }

    /**
     * This device's `first_wins` writes that lost to an earlier one in the server's order, oldest first, so the app
     * can tell the person ("that name was taken"). [changes] names the changes in `lostClaimsList` as it happens;
     * this list keeps them until [dismissLostClaims]. A write still pending shows as written, tentatively. A write
     * that went again after a refusal has a new id. Local.
     */
    public suspend fun lostClaims(): List<LostClaim> =
        LostClaimsReply.parseFrom(call(Method.METHOD_LOST_CLAIMS, lostClaimsRequest {})).claimsList

    /** Takes the claims of [changes] off [lostClaims] once the app has told the person. Local. */
    public suspend fun dismissLostClaims(changes: List<ByteString>) {
        call(Method.METHOD_DISMISS_LOST_CLAIMS, dismissLostClaimsRequest { this.changes.addAll(changes) })
    }

    /** What hasn't reached the server yet: changes in the outbox and file uploads waiting to go. Local, offline too. */
    public suspend fun unsynced(): Unsynced =
        UnsyncedReply.parseFrom(call(Method.METHOD_UNSYNCED, unsyncedRequest {}))

    /**
     * Pushes what is pending now and waits until the server has all of it or [timeoutMs] passes, whichever comes
     * first; returns what is left (empty when everything synced). Sync must be on ([start]); uploads also wait for the
     * transfer policy. Sign-out: flush for a few seconds; if anything is left, show it ([pending]) and let the person
     * sync (flush again), discard ([discardPending], after [copyToLocal] to keep a copy) or stay signed in.
     */
    public suspend fun flush(timeoutMs: Long = 5_000): Unsynced {
        if (timeoutMs < 0) throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "timeoutMs must be 0 or more")
        return UnsyncedReply.parseFrom(call(Method.METHOD_FLUSH, flushRequest { this.timeoutMs = timeoutMs }))
    }

    /**
     * Drops pending changes (`LocalChange.changeId` from [pending]) and undoes them on this device, at the person's
     * request: what they touched goes back to what the server confirmed plus the changes still pending. Ids no longer
     * pending are skipped, so take them from the newest list: a write that went again after a refusal has a new id. A
     * change already on its way may still reach the server: [stop] first, then read [pending], to be sure. Local.
     */
    public suspend fun discardPending(changes: List<ByteString>) {
        call(Method.METHOD_DISCARD_PENDING, discardPendingRequest { this.changes.addAll(changes) })
    }

    /**
     * Makes a space that lives only on this device (guest data before sign-in, drafts that must never leave, a copy
     * kept at sign-out) and returns its id: everything written to it stays here, and `wipe(keepLocal = true)` keeps
     * it. Local.
     */
    public suspend fun createLocalSpace(kind: String): ByteString {
        val request = createLocalSpaceRequest { this.kind = kind }
        return CreateLocalSpaceReply.parseFrom(call(Method.METHOD_CREATE_LOCAL_SPACE, request)).space
    }

    /** The spaces that live only on this device, oldest first. Local. */
    public suspend fun localSpaces(): List<LocalSpace> =
        LocalSpacesReply.parseFrom(call(Method.METHOD_LOCAL_SPACES, localSpacesRequest {})).spacesList

    /**
     * Deletes a local space and everything in it, its files' bytes on this device too. INVALID for a space that syncs.
     * Local.
     */
    public suspend fun deleteLocalSpace(space: ByteString) {
        call(Method.METHOD_DELETE_LOCAL_SPACE, deleteLocalSpaceRequest { this.space = space })
    }

    /**
     * Copies records and kv entries into the local space [target], every field with its stamp, and returns how many it
     * copied. A record already there with the same id is replaced; series points are not copied. INVALID unless
     * [target] is a local space. Local.
     */
    public suspend fun copyToLocal(target: ByteString, what: CopyToLocal): Long {
        val request = copyToLocalRequest {
            this.target = target
            when (what) {
                is CopyToLocal.Pending -> pending = copyPending {}
                is CopyToLocal.Changes -> changes = copyChanges { this.changes.addAll(what.changes) }
                is CopyToLocal.Space -> space = what.space
            }
        }
        return CopyToLocalReply.parseFrom(call(Method.METHOD_COPY_TO_LOCAL, request)).copied
    }

    /**
     * Imports the local space [from] into the synced space [into] (guest data at sign-in): each record merges by id and
     * stamp, kv entries by stamp, and series chunks the target lacks are appended. The writes sync like any other.
     * Idempotent. Reports likely duplicates for the app to merge or keep. A move is this followed by
     * [deleteLocalSpace]. Local.
     */
    public suspend fun importLocal(from: ByteString, into: ByteString): ImportedLocal =
        ImportLocalReply.parseFrom(
            call(
                Method.METHOD_IMPORT_LOCAL,
                importLocalRequest {
                    this.from = from
                    this.into = into
                },
            ),
        )

    /**
     * Erases what this device holds for the account, at sign-out or once [status] says `SYNC_STATUS_REVOKED`.
     * Nothing is uploaded first. Sync stops; the database (records, the outbox, "Couldn't sync", cursors, sealed keys,
     * the device id) is scrubbed and its files deleted; the keys in memory are zeroed; staged uploads and cached
     * downloads are deleted.
     *
     * [keepLocal]: the local spaces (a space [importSpace] read in, guest data) and the files their records refer to
     * stay. The database file stays, scrubbed, with a new device id, and a client opened on the same path (and store
     * key) finds them.
     *
     * The client is closed afterwards. Then remove the account root key and the sign-in from the Keystore, and open a
     * new client for the next account. When it throws the client is closed too: open the path again and wipe again
     * (`ERROR_CODE_RETRY`: another connection was still reading the database). Local.
     */
    public suspend fun wipe(keepLocal: Boolean = false) {
        try {
            call(Method.METHOD_WIPE, wipeRequest { this.keepLocal = keepLocal })
        } finally {
            close()
        }
    }

    /**
     * Opens a space that sleeps: an archived space isn't pulled until it moves (design §6.3), so a device that never
     * synced it has none of its records. Call it when the person opens one; it is pulled now (or once connected) and
     * kept up while the client runs.
     */
    public suspend fun wakeSpace(space: ByteString) {
        call(Method.METHOD_WAKE_SPACE, wakeSpaceRequest { this.space = space })
    }

    /** Changes from the server this device couldn't open (a missing key, a bad signature). */
    public suspend fun quarantined(): List<Quarantined> =
        QuarantinedReply.parseFrom(call(Method.METHOD_QUARANTINED, quarantinedRequest {})).changesList

    /**
     * Searches the records of table collection [collection] on this device for [text] in its `fts` fields (design §14.2
     * B6): records holding every word, the last one as a prefix unless the text ends with a space, best first, at most
     * [limit] (0 takes 20, at most 1000). Case and diacritics don't matter, and FTS5 query syntax is taken as words.
     * [space] null searches every space; [snippet] asks for an excerpt of each hit. Local: it never asks the server, so it
     * works offline and a search in a private space stays on the device.
     */
    public suspend fun search(
        collection: String,
        text: String,
        space: ByteString? = null,
        limit: Int = 0,
        snippet: SearchSnippet? = null,
    ): List<SearchHit> {
        val request = searchRequest {
            if (space != null) this.space = space
            this.collection = collection
            this.text = text
            this.limit = limit
            if (snippet != null) this.snippet = snippet
        }
        return SearchReply.parseFrom(call(Method.METHOD_SEARCH, request)).hitsList
    }

    /**
     * A record's history, newest first (#172): each change that altered it within its collection's `history_days`, this
     * device's and others', with who wrote it and each field from what to what, as this device saw it. Empty when the
     * collection keeps none. Local: it works offline and in private spaces.
     */
    public suspend fun history(space: ByteString, collection: String, id: ByteString): List<HistoryEntry> {
        val request = historyRequest {
            this.space = space
            this.collection = collection
            this.id = id
        }
        return HistoryReply.parseFrom(call(Method.METHOD_HISTORY, request)).entriesList
    }

    /**
     * Checks the signature of a record of a `signed = true` collection (design §7.8): who signed it (device and account
     * identity), when, the signed values, and whether it still verifies (`SIGNATURE_STATUS_INTACT`; an edit since leaves
     * it `SIGNATURE_STATUS_EDITED`). A client opened with an account signs each record it creates in such a collection;
     * without one the create fails with `ERROR_CODE_INVALID`. Null when this device doesn't hold the record. Local: no
     * keys, no network.
     */
    public suspend fun verifyRecord(space: ByteString, collection: String, id: ByteString): RecordSignature? {
        val request = verifyRecordRequest {
            this.space = space
            this.collection = collection
            this.id = id
        }
        val reply = VerifyRecordReply.parseFrom(call(Method.METHOD_VERIFY_RECORD, request))
        return if (reply.hasSignature()) reply.signature else null
    }

    /**
     * Undoes a change from [history] with a new change that syncs like any write: fields back to their earlier values, a
     * create to Trash, a delete restored. A field that changed again since stays as it is and is listed in `skippedList`,
     * so an undo never overwrites a later edit; undoing the undo redoes the change. Throws [TeisyncException] with
     * `ERROR_CODE_NOT_FOUND` when the change isn't in any history on this device. Take the id from [history]: a write
     * that went again after a refusal has a new one.
     */
    public suspend fun undo(changeId: ByteString): Undone =
        UndoReply.parseFrom(call(Method.METHOD_UNDO, undoRequest { this.changeId = changeId }))

    /**
     * The deleted records of [space] that can still be restored, most recently deleted first. Restore one with [write] and
     * `Ops.restore`; a record past its collection's `retention_days` left Trash for good, and restoring it fails with
     * `ERROR_CODE_NOT_FOUND`.
     */
    public suspend fun trash(space: ByteString): List<TrashItem> =
        TrashReply.parseFrom(call(Method.METHOD_TRASH, trashRequest { this.space = space })).itemsList

    /** Every live entry of a kv collection in a space, in key order. */
    public suspend fun kvEntries(space: ByteString, collection: String): List<KvEntry> {
        val request = kvEntriesRequest {
            this.space = space
            this.collection = collection
        }
        return KvEntriesReply.parseFrom(call(Method.METHOD_KV_ENTRIES, request)).entriesList
    }

    // Windows

    /**
     * Subscribes to a server stream, such as a ranked feed or a post's comments. The window is kept on this device
     * and read with [window], offline too; [changes] tells when it changes. The same stream and params give the same
     * id.
     */
    public suspend fun subscribe(stream: String, params: Map<String, Value> = emptyMap()): Long {
        val request = subscribeRequest {
            this.stream = stream
            this.params.putAll(params)
        }
        return SubscribeReply.parseFrom(call(Method.METHOD_SUBSCRIBE, request)).id
    }

    /**
     * Subscribes to one page of a stream (design §6.4, queries), such as a long ranked list: at most [limit] records
     * (1 to 1000), the first page with an empty [cursor], the next with the
     * `nextCursor` of the page before's window. Each page is a subscription of its own, kept on this device and read
     * with [window], offline too; unsubscribe from the pages the app no longer shows.
     */
    public suspend fun subscribePage(
        stream: String,
        params: Map<String, Value> = emptyMap(),
        limit: Int,
        cursor: ByteString = ByteString.EMPTY,
    ): Long {
        val request = subscribeRequest {
            this.stream = stream
            this.params.putAll(params)
            this.limit = limit
            this.cursor = cursor
        }
        return SubscribeReply.parseFrom(call(Method.METHOD_SUBSCRIBE, request)).id
    }

    /** Asks the server for a subscription's window again (pull to refresh). */
    public suspend fun refresh(subscription: Long) {
        call(Method.METHOD_REFRESH, refreshRequest { id = subscription })
    }

    /** Ends a subscription. */
    public suspend fun unsubscribe(subscription: Long) {
        call(Method.METHOD_UNSUBSCRIBE, unsubscribeRequest { id = subscription })
    }

    /** A subscription's window as this device has it (records in order, when loaded, any error), or null. */
    public suspend fun window(subscription: Long): Window? {
        val reply = WindowReply.parseFrom(call(Method.METHOD_WINDOW, windowRequest { id = subscription }))
        return if (reply.hasWindow()) reply.window else null
    }

    // Files

    /**
     * Attaches a file: returns the value for a `blob` field and uploads the bytes in the background (staged on this
     * device until then). Write the value in the same space. Needs `files` at open.
     */
    public suspend fun attach(
        space: ByteString,
        data: ByteString,
        mediaType: String,
        mode: FileMode = FileMode.FILE_MODE_SEALED,
        name: String? = null,
    ): Value {
        val request = attachRequest {
            this.space = space
            this.data = data
            this.mode = mode
            this.mediaType = mediaType
            if (name != null) this.name = name
        }
        return AttachReply.parseFrom(call(Method.METHOD_ATTACH, request)).value
    }

    /**
     * Attaches the file at [path] like [attach], without reading it into memory: it is sealed and staged chunk by
     * chunk, so a large video costs one chunk of memory. Needs `files` at open.
     */
    public suspend fun attachPath(
        space: ByteString,
        path: String,
        mediaType: String,
        mode: FileMode = FileMode.FILE_MODE_SEALED,
        name: String? = null,
    ): Value {
        val request = attachPathRequest {
            this.space = space
            this.path = path
            this.mode = mode
            this.mediaType = mediaType
            if (name != null) this.name = name
        }
        return AttachReply.parseFrom(call(Method.METHOD_ATTACH_PATH, request)).value
    }

    /**
     * Attaches a file for the blob field [collection].[field], like [attach]: stored the way the field's `upload`
     * says, and refused at once (`ERROR_CODE_TOO_LARGE`, or `ERROR_CODE_INVALID` for another type) past the field's
     * `max_bytes` or `types`. The upload names the field, so the server applies the same policy.
     */
    public suspend fun attachField(
        space: ByteString,
        collection: String,
        field: String,
        data: ByteString,
        mediaType: String,
        name: String? = null,
    ): Value {
        val request = attachRequest {
            this.space = space
            this.data = data
            this.collection = collection
            this.field = field
            this.mediaType = mediaType
            if (name != null) this.name = name
        }
        return AttachReply.parseFrom(call(Method.METHOD_ATTACH, request)).value
    }

    /**
     * Attaches the file at [path] for the blob field [collection].[field], like [attachField], without reading it
     * into memory; its size is checked before anything is staged.
     */
    public suspend fun attachFieldPath(
        space: ByteString,
        collection: String,
        field: String,
        path: String,
        mediaType: String,
        name: String? = null,
    ): Value {
        val request = attachPathRequest {
            this.space = space
            this.path = path
            this.collection = collection
            this.field = field
            this.mediaType = mediaType
            if (name != null) this.name = name
        }
        return AttachReply.parseFrom(call(Method.METHOD_ATTACH_PATH, request)).value
    }

    /**
     * What a file reference (a `blob` field's value) says about its file: size, media type, name, pixel size, length,
     * the names of its variants and how it is stored. Local; needs no `files`.
     */
    public suspend fun fileInfo(value: Value): FileInfoReply =
        FileInfoReply.parseFrom(call(Method.METHOD_FILE_INFO, fileInfoRequest { this.value = value }))

    /**
     * The bytes of a file's variant [name] (a thumbnail, a preview), fetched without the original: a list shows
     * thumbnails without downloading originals. Null when the file has no such variant. Needs `files` at open.
     */
    public suspend fun fetchVariant(value: Value, name: String): ByteString? {
        val request = fetchVariantRequest {
            this.value = value
            this.name = name
        }
        val reply = FetchVariantReply.parseFrom(call(Method.METHOD_FETCH_VARIANT, request))
        return if (reply.hasData()) reply.data else null
    }

    /**
     * Writes a file's variant [name] to [path] like [fetchToPath]; false (and nothing written) when the file has no
     * such variant. Needs `files` at open.
     */
    public suspend fun fetchVariantToPath(value: Value, name: String, path: String): Boolean {
        val request = fetchVariantToPathRequest {
            this.value = value
            this.name = name
            this.path = path
        }
        return FetchVariantToPathReply.parseFrom(call(Method.METHOD_FETCH_VARIANT_TO_PATH, request)).found
    }

    /** A file's bytes (a `blob` field's value): inline, staged or cached on this device, or downloaded and checked. */
    public suspend fun fetch(value: Value): ByteString =
        FetchReply.parseFrom(call(Method.METHOD_FETCH, fetchRequest { this.value = value })).data

    /**
     * Writes a file's bytes (a `blob` field's value) to [path] without holding the file in memory: downloaded chunk
     * by chunk, each checked. [path] appears only once it is complete. A download stopped by the network keeps its
     * partial file beside [path], and the next call for the same file and path resumes from it; bad bytes are never
     * kept. For large files; [fetch] for small ones.
     */
    public suspend fun fetchToPath(value: Value, path: String) {
        val request = fetchToPathRequest {
            this.value = value
            this.path = path
        }
        call(Method.METHOD_FETCH_TO_PATH, request)
    }

    /**
     * Frees the space a file (a `blob` field's value) takes on this device: its cached copy goes, and [fetch]
     * downloads it again. Returns the bytes freed (0 for a file kept inside its record, or not cached). Throws
     * `INVALID` for a file that hasn't uploaded yet: this device holds its only copy.
     */
    public suspend fun offload(value: Value): Long =
        OffloadReply.parseFrom(call(Method.METHOD_OFFLOAD, offloadRequest { this.value = value })).freed

    /**
     * Pins a record for offline use: time never evicts it from this device (load by recency, a feed window's TTL, a
     * stream's `since` window). Losing access to its space still takes it away. One this device let go of for its age
     * comes back with the next change, or when opened ([openRecord]).
     */
    public suspend fun pin(space: ByteString, collection: String, id: ByteString) {
        call(Method.METHOD_PIN, pinRequest {
            this.space = space
            this.collection = collection
            this.id = id
        })
    }

    /** Unpins a record; if time would have evicted it already, it goes now. */
    public suspend fun unpin(space: ByteString, collection: String, id: ByteString) {
        call(Method.METHOD_UNPIN, unpinRequest {
            this.space = space
            this.collection = collection
            this.id = id
        })
    }

    /** The records pinned in [space], by collection then id. */
    public suspend fun pinned(space: ByteString): List<PinnedRecord> =
        PinnedReply.parseFrom(call(Method.METHOD_PINNED, pinnedRequest { this.space = space })).recordsList

    /**
     * A record as [get] reads it, fetched from the server first when this device let it go of for its age (a
     * collection's `load = { instant_within, by }`); it then stays for the window TTL, offline too. Needs the network
     * only for such a record; null when there is no such record.
     */
    public suspend fun openRecord(space: ByteString, collection: String, id: ByteString): Row? {
        val request = getRequest {
            this.space = space
            this.collection = collection
            this.id = id
        }
        val reply = GetReply.parseFrom(call(Method.METHOD_OPEN_RECORD, request))
        return if (reply.hasRow()) reply.row else null
    }

    /**
     * The records of [collection] this device let go of for their age, newest first, records in Trash left out; at
     * most [limit] (0: all). [openRecord] brings one back.
     */
    public suspend fun evicted(space: ByteString, collection: String, limit: Int = 0): List<EvictedRecord> =
        EvictedReply.parseFrom(
            call(Method.METHOD_EVICTED, evictedRequest {
                this.space = space
                this.collection = collection
                this.limit = limit.coerceAtLeast(0)
            }),
        ).recordsList

    /**
     * The id that stands for record [id] of [collection] (design §4.3): where its redirects ([Ops.redirect]) lead
     * among the records this device holds, or [id] itself. Stored references are never rewritten; resolve one with
     * this before following it. [get] resolves on its own (and marks the row `redirectedFrom`).
     */
    public suspend fun resolve(space: ByteString, collection: String, id: ByteString): ByteString =
        ResolveReply.parseFrom(
            call(Method.METHOD_RESOLVE, resolveRequest {
                this.space = space
                this.collection = collection
                this.id = id
            }),
        ).id

    /**
     * Says that [space] no longer needs a file (a `blob` field's value): call it when the record holding it is
     * deleted, or the field gets another file, and no other record of the space refers to it. The server stops
     * counting it for quotas at once and deletes it after its grace period unless the space commits it again. This
     * device's copies go now; the request is sent in the background.
     */
    public suspend fun releaseFile(space: ByteString, value: Value) {
        call(Method.METHOD_RELEASE_FILE, releaseFileRequest {
            this.space = space
            this.value = value
        })
    }

    /**
     * File bytes the signed-in account holds on the server and its quota, and those of [space] when given (for a
     * storage page). Needs the network.
     */
    public suspend fun fileUsage(space: ByteString? = null): FileUsageReply =
        FileUsageReply.parseFrom(call(Method.METHOD_FILE_USAGE, fileUsageRequest { this.space = space ?: ByteString.EMPTY }))

    /**
     * The device's network and power state. Call it from a `ConnectivityManager.NetworkCallback` (validated, not
     * metered) and on `PowerManager.ACTION_POWER_SAVE_MODE_CHANGED`; background uploads follow it and the transfer
     * policy, and nothing polls in between.
     */
    public suspend fun setTransferConditions(online: Boolean, metered: Boolean, lowPower: Boolean) {
        call(Method.METHOD_SET_TRANSFER_CONDITIONS, setTransferConditionsRequest {
            this.online = online
            this.metered = metered
            this.lowPower = lowPower
        })
    }

    /**
     * When background uploads may run: on metered networks (an app's data-saver setting) and in battery saver.
     * Until set: metered yes, low power no. Downloads the app asks for always run.
     */
    public suspend fun setTransferPolicy(onMetered: Boolean, onLowPower: Boolean) {
        call(Method.METHOD_SET_TRANSFER_POLICY, setTransferPolicyRequest {
            this.onMetered = onMetered
            this.onLowPower = onLowPower
        })
    }

    /**
     * Hands up to [maxFiles] due uploads to a background transfer service (design §9, background transfers; WorkManager
     * on Android): one task per object the server doesn't hold yet, each a request that sends a staged file. Run them
     * and report each with [reportTransfer]; the engine commits a file after its last task. The files are the host's
     * for a day (the engine's own worker leaves them) unless a failure is reported first. Needs the network and
     * `files` at open.
     */
    public suspend fun planUploads(maxFiles: Int = 8): TransferPlan =
        TransferPlanReply.parseFrom(call(Method.METHOD_PLAN_UPLOADS, planUploadsRequest { this.maxFiles = maxFiles.coerceIn(0, 64) }))

    /**
     * Plans downloading a file (a `blob` field's value) to [path] in a background transfer service: tasks that write
     * the file's objects to the paths they name. After the last one is reported the engine checks the file and puts
     * it at [path], as [fetchToPath] does. A file this device holds is written at once (no tasks).
     */
    public suspend fun planDownload(value: Value, path: String): TransferPlan =
        TransferPlanReply.parseFrom(call(Method.METHOD_PLAN_DOWNLOAD, planDownloadRequest {
            this.value = value
            this.path = path
        }))

    /**
     * Reports a planned task: [error] null when it succeeded (a 2xx answer, and a download's body is at the task's
     * path), else what went wrong. The file's last task commits an upload (needs the network) or puts a download in
     * place; a failure sends the upload back to the queue with backoff (RETRY) or fails the download.
     */
    public suspend fun reportTransfer(task: Long, error: String? = null): TransferReport =
        ReportTransferReply.parseFrom(call(Method.METHOD_REPORT_TRANSFER, reportTransferRequest {
            this.task = task
            this.ok = error == null
            this.error = error ?: ""
        }))

    // Series (ride tracks, sensor logs; design §9b)

    /**
     * Writes one chunk of [parent]'s series in append collection [collection] (a ride's track points, say), in its
     * own transaction, numbered one past the series' last chunk on this device; it syncs in the background.
     * [values] holds [columns] integers per point, row after row; scale real numbers first (degrees × 10⁷ for
     * latitude and longitude, centimetres, milliseconds). Column 0 is the key (time, distance) and must not go down
     * within a chunk. Batch points into chunks of a few hundred (a minute or five of a 1 Hz track). Returns the
     * chunk's number.
     */
    public suspend fun appendSeries(
        space: ByteString,
        collection: String,
        parent: ByteString,
        columns: Int,
        values: LongArray,
    ): Long {
        val request = appendSeriesRequest {
            this.space = space
            this.collection = collection
            this.parent = parent
            this.points = seriesPoints {
                this.columns = columns
                this.values.addAll(values.asList())
            }
        }
        return AppendSeriesReply.parseFrom(call(Method.METHOD_APPEND_SERIES, request)).seq
    }

    /**
     * [parent]'s series points whose key is in [[from], [to]) (null: open), in series order, at most [limit] (0:
     * all), chunk by chunk. When `more` is set, read on from the last key plus one. From the local database, offline
     * too; only the chunks that overlap the range are unpacked.
     */
    public suspend fun readSeries(
        space: ByteString,
        collection: String,
        parent: ByteString,
        from: Long? = null,
        to: Long? = null,
        limit: Int = 0,
    ): ReadSeriesReply {
        val request = readSeriesRequest {
            this.space = space
            this.collection = collection
            this.parent = parent
            if (from != null) this.from = from
            if (to != null) this.to = to
            this.limit = limit
        }
        return ReadSeriesReply.parseFrom(call(Method.METHOD_READ_SERIES, request))
    }

    /**
     * Deletes [parent]'s series in [collection] for good, here and on the server (which stops counting it and refuses
     * later chunks). Deleting the parent record does this already when the collection says `on_delete = "cascade"`.
     */
    public suspend fun deleteSeries(space: ByteString, collection: String, parent: ByteString) {
        call(Method.METHOD_DELETE_SERIES, deleteSeriesRequest {
            this.space = space
            this.collection = collection
            this.parent = parent
        })
    }

    /** Where this device's upload of a file stands, or null when it wasn't uploaded from here. */
    public suspend fun uploadState(value: Value): UploadState? {
        val reply = UploadStateReply.parseFrom(call(Method.METHOD_UPLOAD_STATE, uploadStateRequest { this.value = value }))
        return if (reply.hasState()) reply.state else null
    }

    // Private spaces

    /**
     * An account's card: this account's own when [account] is null, else the one the server holds for [account]
     * (checked). Share your own (a link, a QR code) so others can add you with [addMember].
     */
    public suspend fun accountCard(account: ByteString? = null): AccountCard =
        AccountCardReply.parseFrom(call(Method.METHOD_ACCOUNT_CARD, accountCardRequest { this.account = account ?: ByteString.EMPTY }))

    /** The members of a private space and their roles, from its membership log on this device. */
    public suspend fun members(space: ByteString): List<Member> =
        MembersReply.parseFrom(call(Method.METHOD_MEMBERS, membersRequest { this.space = space })).membersList

    /**
     * The identity changes in [space] (a member locked everything and moved to a new root key), oldest first, from its
     * membership log on this device. Show them as a key-change notice: the same account, with new keys.
     */
    public suspend fun identityChanges(space: ByteString): List<IdentityChange> =
        IdentityChangesReply.parseFrom(call(Method.METHOD_IDENTITY_CHANGES, identityChangesRequest { this.space = space }))
            .changesList

    /** Whether this device holds a key for [space] (it can read and write it). */
    public suspend fun hasKey(space: ByteString): Boolean =
        HasKeyReply.parseFrom(call(Method.METHOD_HAS_KEY, hasKeyRequest { this.space = space })).hasKey

    // Franking

    /**
     * The franking of a message this device received in a private space (design §7.6), when the record's collection
     * has a franking field and the server tags the space's kind; null otherwise. A report hands both to the operator
     * with the plaintext and the opening key.
     */
    public suspend fun franking(space: ByteString, record: ByteString): Franking? {
        val request = frankingRequest {
            this.space = space
            this.record = record
        }
        val reply = FrankingReply.parseFrom(call(Method.METHOD_FRANKING, request))
        return if (reply.hasFranking()) Franking(reply.franking.commitment, reply.franking.tag) else null
    }

    /** A new opening key for one franked message (32 random bytes). Keep it inside the encrypted record. */
    public suspend fun frankingOpeningKey(): ByteString =
        FrankingOpeningKeyReply.parseFrom(call(Method.METHOD_FRANKING_OPENING_KEY, frankingOpeningKeyRequest {})).key

    /**
     * The commitment to a message's [plaintext] under its [openingKey] (HMAC-SHA256, 32 bytes), for the collection's
     * franking field. Fails with INVALID unless the key is 32 bytes.
     */
    public suspend fun frankingCommitment(openingKey: ByteString, plaintext: ByteString): ByteString {
        val request = frankingCommitmentRequest {
            this.openingKey = openingKey
            this.plaintext = plaintext
        }
        return FrankingCommitmentReply.parseFrom(call(Method.METHOD_FRANKING_COMMITMENT, request)).commitment
    }

    /**
     * Seals [plaintext] for the current members of the private space [space], signed by this account, for the app
     * to relay (a push, an alert) through a server that can't read it. [label] names what it is for (1 to 64
     * printable ASCII characters, such as `myapp/v1/alert`) and [context] what it is about (a kind, an alert id);
     * both are bound into it, so it opens only with the same ones, in the same space. Leave [signLabel] empty
     * unless an existing format needs one. Local: no network. Fails with NOT_FOUND while this device holds no key
     * for the space and FORBIDDEN once this account was removed from it.
     */
    public suspend fun sealForSpace(
        space: ByteString,
        label: String,
        context: ByteString,
        plaintext: ByteString,
        signLabel: String = "",
    ): ByteString {
        val request = sealForSpaceRequest {
            this.space = space
            this.purpose = sealPurpose {
                this.label = label
                this.signLabel = signLabel
            }
            this.context = context
            this.plaintext = plaintext
        }
        return SealForSpaceReply.parseFrom(call(Method.METHOD_SEAL_FOR_SPACE, request)).sealed
    }

    /**
     * Opens a payload sealed with [sealForSpace] for [space], with the same [label], [context] and [signLabel], and
     * says who sealed it. The sender must be a member of the space now. Fails with NOT_FOUND without a key for the
     * epoch it names, FORBIDDEN when the sender isn't a member and CORRUPT when it doesn't open.
     */
    public suspend fun openSealed(
        space: ByteString,
        label: String,
        context: ByteString,
        sealed: ByteString,
        signLabel: String = "",
    ): Unsealed {
        val request = openSealedRequest {
            this.space = space
            this.purpose = sealPurpose {
                this.label = label
                this.signLabel = signLabel
            }
            this.context = context
            this.sealed = sealed
        }
        return Unsealed.parseFrom(call(Method.METHOD_OPEN_SEALED, request))
    }

    /**
     * Creates an end-to-end encrypted space of the app-defined [kind], with this account as its only member and
     * admin, and returns its id. Needs the network.
     *
     * Throws [ErrorCode.ERROR_CODE_RETRY] while this device doesn't have the account's newest key (it just signed in with a
     * recovery code, say): another of the account's devices hands it over when it is online. Try again after its
     * `retryAfterMs`; nothing was created. After a server restore it may throw [ErrorCode.ERROR_CODE_FORBIDDEN] until the
     * app restarts or the account's key moves on. Writes to a new space wait on this device until its first key exists;
     * when the network fails before that, this device goes on by itself later.
     */
    public suspend fun createPrivateSpace(kind: String): ByteString =
        CreatePrivateSpaceReply.parseFrom(call(Method.METHOD_CREATE_PRIVATE_SPACE, createPrivateSpaceRequest { this.kind = kind })).space

    /**
     * Starts the key log of a private space the app's backend created with this account as an admin member, or that an
     * earlier version made and then failed to start: that one can't be deleted before it started.
     */
    public suspend fun startPrivateSpace(space: ByteString) {
        call(Method.METHOD_START_PRIVATE_SPACE, startPrivateSpaceRequest { this.space = space })
    }

    /**
     * Opens a space the server already created private, such as the personal space of a server with
     * `[personal_space] mode = "private"`, or a private space the app's backend created with this account as admin.
     * Local and offline: call it before the first write, even before the first connection. Writes wait on this device
     * and are sealed once the space's first key exists, never sent plain; the engine starts the key log once a
     * handshake lists the space as private with this account as admin, and resumes after a restart. Calling it again
     * changes nothing. A space's mode is fixed: throws [ErrorCode.ERROR_CODE_INVALID] when the last handshake listed
     * the space as readable. Follow it with [privateState].
     */
    public suspend fun openPrivateSpace(space: ByteString) {
        call(Method.METHOD_OPEN_PRIVATE_SPACE, openPrivateSpaceRequest { this.space = space })
    }

    /**
     * How far [space] is on this device as a private space: not opened, waiting for its first key, private, or failed
     * (the server keeps it readable; this account isn't its admin and no key log exists). Local; poll it while the UI
     * shows it.
     */
    public suspend fun privateState(space: ByteString): PrivateState =
        PrivateStateReply.parseFrom(call(Method.METHOD_PRIVATE_STATE, privateStateRequest { this.space = space })).state

    /**
     * Exports [space] to a zip at [path] for the person whose data it is: every record, append chunk, kv entry and
     * series chunk this device holds, decrypted, as JSON lines named by the schema, each file's bytes, and a manifest
     * (`export.json`). Files this device doesn't have are downloaded; one it can't get is listed in
     * `missingFilesList` rather than failing the export. [path] appears only once complete.
     */
    public suspend fun exportSpace(space: ByteString, path: String): ExportSummary =
        ExportSpaceReply.parseFrom(
            call(Method.METHOD_EXPORT_SPACE, exportSpaceRequest {
                this.space = space
                this.path = path
            }),
        )

    /**
     * Imports a zip made by [exportSpace] (on this device or another, or by a server) into a new local space of its
     * kind: records keep their ids, files are attached in the new space and stay on this device. Lines, collections
     * and fields this schema doesn't have are skipped and counted. Local; on failure nothing is kept.
     */
    public suspend fun importSpace(path: String): ImportSummary =
        ImportSpaceReply.parseFrom(call(Method.METHOD_IMPORT_SPACE, importSpaceRequest { this.path = path }))

    /**
     * Adds an account to [space] with [role], by its [card] or its [account] id (exactly one), and gives it every key
     * this device holds for the space. Only an admin can. Fails with `ERROR_CODE_CONFLICT` when another admin changed
     * the members first.
     */
    public suspend fun addMember(space: ByteString, role: Role, card: ByteString? = null, account: ByteString? = null) {
        require((card == null) != (account == null)) { "pass a card or an account" }
        val request = addMemberRequest {
            this.space = space
            this.role = role
            if (card != null) this.card = card else if (account != null) this.account = account
        }
        call(Method.METHOD_ADD_MEMBER, request)
    }

    /**
     * Removes a member, by its [identity] key or its [account] id (exactly one), and moves the space to a new key
     * epoch that only the remaining members receive.
     */
    public suspend fun removeMember(space: ByteString, identity: ByteString? = null, account: ByteString? = null) {
        require((identity == null) != (account == null)) { "pass an identity or an account" }
        val request = removeMemberRequest {
            this.space = space
            if (identity != null) this.identity = identity else if (account != null) this.account = account
        }
        call(Method.METHOD_REMOVE_MEMBER, request)
    }

    /**
     * Invites an account to [space] with [role], by its [card] or its [account] id (exactly one). It joins only when
     * it accepts; until then it reads nothing and isn't a member. With [history] it reads everything written before
     * too once it accepts. Only an admin can.
     */
    public suspend fun invite(
        space: ByteString,
        role: Role,
        card: ByteString? = null,
        account: ByteString? = null,
        history: Boolean = true,
    ) {
        require((card == null) != (account == null)) { "pass a card or an account" }
        val request = inviteRequest {
            this.space = space
            this.role = role
            this.history = history
            if (card != null) this.card = card else if (account != null) this.account = account
        }
        call(Method.METHOD_INVITE, request)
    }

    /** The private spaces this account is invited to and hasn't answered, as this device knows them. */
    public suspend fun invitations(): List<Invitation> =
        InvitationsReply.parseFrom(call(Method.METHOD_INVITATIONS, invitationsRequest {})).invitationsList

    /** Accepts the invitation to [space]: this account becomes a member and the space syncs. Needs the network. */
    public suspend fun accept(space: ByteString) {
        call(Method.METHOD_ACCEPT, acceptRequest { this.space = space })
    }

    /** Declines the invitation to [space]. Needs the network. */
    public suspend fun decline(space: ByteString) {
        call(Method.METHOD_DECLINE, declineRequest { this.space = space })
    }

    /**
     * Asks to join the readable or server space [space] (a club, a team): the app's backend decides, and the space syncs
     * once the membership is active. True when the request is stored, false when this account is in the space already.
     * Throws FORBIDDEN for an account the space banned, INVALID for a private space. Needs `apiUrl` and the network.
     */
    public suspend fun askToJoin(space: ByteString): Boolean =
        AskToJoinReply.parseFrom(call(Method.METHOD_ASK_TO_JOIN, askToJoinRequest { this.space = space })).requested

    /**
     * Leaves the private space [space]. This account stops receiving it at once, and its devices drop the space
     * ([leftSpaces]); a remaining member's device starts a new key epoch on its own, so it reads nothing written after. The space
     * keeps an admin: its last admin hands the role over first ([setRole]), and its last member deletes it instead
     * ([deletePrivateSpace]). Fails with CONFLICT when the members changed first. Needs the network.
     */
    public suspend fun leave(space: ByteString) {
        call(Method.METHOD_LEAVE, leaveRequest { this.space = space })
    }

    /**
     * Leaves [from] with the records this account created there (#156): each moves to [to] with the same id and its
     * values as merged (other members' edits included), leaving a tombstone in [from] that names [to], at most 200
     * records per change. Records others created stay, and so do key-value entries and series chunks; only records
     * this device holds move. The copies in [to] go first and the server takes them (it waits up to [timeoutMs] in
     * all; sync must be on) before [from] lets go; a refused copy (`refused`) stops it there. It leaves [from] when it
     * is private and nothing was refused. What the app writes in [from] meanwhile comes along; from the last check on,
     * writes in a private [from] throw INVALID until the account is out. When the server's answer to the leave doesn't
     * come in time, `pending` is above 0 and [from] stays closed until the server's next list of spaces.
     *
     * What anyone changes on a copy in [to] meanwhile stays, and a copy put in Trash there stays there, unless its
     * record was written in [from] since. Three things don't come along: a field another device set in [from] before
     * the record was copied, heard of only after (the copy's value wins); what is counted, or added to or taken from a
     * set, on a record after it left [from]; and what another device of the account wrote in [from] and this one hasn't
     * heard of when it leaves, which stays behind or is refused on that device.
     *
     * Files of moved records stay held by [from] alone. A readable or server space's membership is the app's
     * backend's, so there it stops after the moves. Call it again when `pending` is above 0 or leaving failed: it moves
     * nothing twice. Throws INVALID before the account is known (the first connection, or `accountRoot` for a private
     * space) or when [from] and [to] are the same.
     */
    public suspend fun leaveWith(from: ByteString, to: ByteString, timeoutMs: Long = 30_000): LeaveWithReply {
        if (timeoutMs < 0) throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "timeoutMs must be 0 or more")
        return LeaveWithReply.parseFrom(
            call(
                Method.METHOD_LEAVE_WITH,
                leaveWithRequest {
                    this.from = from
                    this.to = to
                    this.timeoutMs = timeoutMs
                },
            ),
        )
    }

    /**
     * Puts the private space [space] under [parent], another private space: the parent's members become members of it,
     * with their role there, and read all of it. Whoever joins the parent later opens every space under it too (a
     * family and its bikes). Only an admin of [space] who may write in [parent] can; a parent can't have a parent
     * itself. Fails with CONFLICT when the members changed first. Needs the network.
     */
    public suspend fun attachSpace(space: ByteString, parent: ByteString) {
        call(
            Method.METHOD_ATTACH_SPACE,
            attachSpaceRequest {
                this.space = space
                this.parent = parent
            },
        )
    }

    /**
     * Takes the private space [space] out of its parent and starts a new key epoch (a bike is sold): the parent's
     * members stop receiving it at once and read nothing written after. The space's own members stay. Only an admin of
     * the space can. Needs the network.
     */
    public suspend fun detachSpace(space: ByteString) {
        call(Method.METHOD_DETACH_SPACE, detachSpaceRequest { this.space = space })
    }

    /**
     * Gives a member, by its [identity] key or its [account] id (exactly one), a new [role]: hands the admin role
     * over, or makes a writer a reader. Only an admin can, and the space must keep an admin. Needs the network.
     */
    public suspend fun setRole(
        space: ByteString,
        role: Role,
        identity: ByteString? = null,
        account: ByteString? = null,
    ) {
        require((identity == null) != (account == null)) { "pass an identity or an account" }
        val request = setRoleRequest {
            this.space = space
            this.role = role
            if (identity != null) this.identity = identity else if (account != null) this.account = account
        }
        call(Method.METHOD_SET_ROLE, request)
    }

    /**
     * Deletes the private space [space] for everyone: the server erases it and everything in it (records, history,
     * keys, files). Only an admin can; members' devices see the admin's signed delete first. Needs the network.
     */
    public suspend fun deletePrivateSpace(space: ByteString) {
        call(Method.METHOD_DELETE_PRIVATE_SPACE, deletePrivateSpaceRequest { this.space = space })
    }

    /**
     * Makes an invite code for [space], open for [ttlMs] (a minute to 7 days; 2 days by default), offering [role]
     * (with [history], what was written before too). Pass the code on any way you like: whoever redeems it first is
     * invited by an admin device of the space, and no one's account id is needed. Only an admin can; a space has at
     * most 20 open. Needs the network.
     */
    public suspend fun createInvite(
        space: ByteString,
        role: Role = Role.ROLE_WRITER,
        history: Boolean = false,
        ttlMs: Long = 2L * 24 * 3600 * 1000,
    ): CreatedInvite =
        CreateInviteReply.parseFrom(
            call(
                Method.METHOD_CREATE_INVITE,
                createInviteRequest {
                    this.space = space
                    this.role = role
                    this.history = history
                    this.ttlMs = ttlMs
                },
            ),
        )

    /** The open invitations of [space], oldest first (admins only). Needs the network. */
    public suspend fun invites(space: ByteString): List<OpenInvite> =
        InvitesReply.parseFrom(call(Method.METHOD_INVITES, invitesRequest { this.space = space })).invitesList

    /** Revokes an invitation by its [id]: a code no one claimed stops working. Needs the network. */
    public suspend fun revokeInvite(space: ByteString, id: ByteString) {
        call(
            Method.METHOD_REVOKE_INVITE,
            revokeInviteRequest {
                this.space = space
                this.id = id
            },
        )
    }

    /**
     * Makes a share link for [space] (#173): [body] (of media type [contentType], shown under [title]) sealed under a
     * new random secret that only the returned URL's fragment carries. Anyone holding the URL opens it in a browser
     * without an account, for [ttlMs] (a minute to 30 days; a day by default), at most [maxOpens] times (0: no cap),
     * and with [pin] when one is given (4 to 64 characters; hand it out apart from the link). The server never sees
     * the secret or the content. With [liveChannel], the link's holders also follow that ephemeral channel of the
     * space live while the link lasts (a rider's location): this device seals a copy of each message it sends there
     * for them. Admins only. Needs the network.
     */
    public suspend fun createShare(
        space: ByteString,
        contentType: String,
        title: String,
        body: ByteString,
        ttlMs: Long = 24L * 3600 * 1000,
        maxOpens: Int = 0,
        pin: String = "",
        liveChannel: String = "",
    ): CreatedShare =
        CreateShareReply.parseFrom(
            call(
                Method.METHOD_CREATE_SHARE,
                createShareRequest {
                    this.space = space
                    this.contentType = contentType
                    this.title = title
                    this.body = body
                    this.ttlMs = ttlMs
                    this.maxOpens = maxOpens
                    this.pin = pin
                    this.liveChannel = liveChannel
                },
            ),
        )

    /**
     * Seals copies of what this device sends on [channel] in [space] for a share link's holders, from now on until the
     * link lapses: for a link another device made (a group's spectator link that every rider's phone feeds), handed
     * over by the app with the channel it follows. Fails with `NOT_FOUND` when the link doesn't stand or has no live
     * part. Needs the network.
     */
    public suspend fun addLiveShare(space: ByteString, channel: String, url: String): LiveShare =
        AddLiveShareReply.parseFrom(
            call(
                Method.METHOD_ADD_LIVE_SHARE,
                addLiveShareRequest {
                    this.space = space
                    this.channel = channel
                    this.url = url
                },
            ),
        ).share

    /** The share links this device seals live copies for, without their secrets. Local. */
    public suspend fun liveShares(): List<LiveShare> =
        LiveSharesReply.parseFrom(call(Method.METHOD_LIVE_SHARES, liveSharesRequest {})).sharesList

    /** Stops sealing live copies for share link [id] on this device (the link stays); `false` when it didn't. Local. */
    public suspend fun dropLiveShare(id: ByteString): Boolean =
        DropLiveShareReply.parseFrom(call(Method.METHOD_DROP_LIVE_SHARE, dropLiveShareRequest { this.id = id })).dropped

    /** The live share links of [space], oldest first (admins only). Needs the network. */
    public suspend fun shares(space: ByteString): List<ShareLinkInfo> =
        com.teispace.teisync.proto.client.v1.SharesReply
            .parseFrom(call(Method.METHOD_SHARES, sharesRequest { this.space = space }))
            .sharesList

    /** Revokes a share link by its [id]: its next open fails (admins only). Needs the network. */
    public suspend fun revokeShare(space: ByteString, id: ByteString) {
        call(
            Method.METHOD_REVOKE_SHARE,
            revokeShareRequest {
                this.space = space
                this.id = id
            },
        )
    }

    /**
     * Opens a share link from its [url], with its [pin] when it has one, and counts one open, as the browser reader
     * does. Needs no account. Fails with `NOT_FOUND` when it can't be opened (lapsed, spent, revoked or locked),
     * `UNAUTHORIZED` when it needs a PIN and `FORBIDDEN` for a wrong one (counted). Needs the network.
     */
    public suspend fun readShare(url: String, pin: String = ""): SharedContent =
        SharedContent.parseFrom(
            call(
                Method.METHOD_READ_SHARE,
                readShareRequest {
                    this.url = url
                    this.pin = pin
                },
            ),
        )

    /**
     * Arms, or re-arms, the account's scheduled notification [name] (1 to 64 letters, digits, `-`, `_` or `.`) for
     * the members of [space] ([to]: these account ids instead, 16 bytes each): the server sends it at a set time, or
     * once the account's devices stop calling [extendScheduled] (a dead-man's switch), even when this device has died.
     * Arming the same name again replaces it. In a private space [payload] is sealed here for the space's members
     * with [label], [context] and [signLabel], as [sealForSpace] seals, and the recipients open it with [openSealed];
     * in any other space it goes as given. [disclosed] holds plaintext fields the push itself shows (text, numbers or
     * booleans). Returns when it is due (Unix milliseconds). Fails with NOT_FOUND while this device holds no key for
     * a private space or doesn't know the space yet, CONFLICT past 16 armed per account and UNSUPPORTED when the
     * server sends no notifications. Needs `apiUrl`.
     */
    public suspend fun scheduleNotify(
        name: String,
        space: ByteString,
        fire: FireWhen,
        to: List<ByteString> = emptyList(),
        notifyClass: NotifyClass = NotifyClass.NOTIFY_CLASS_NORMAL,
        collapseKey: String = "",
        payload: ByteString = ByteString.EMPTY,
        label: String = "",
        context: ByteString = ByteString.EMPTY,
        disclosed: Map<String, Value> = emptyMap(),
        signLabel: String = "",
    ): Long {
        val request = scheduleNotifyRequest {
            this.name = name
            this.space = space
            this.to.addAll(to)
            this.notifyClass = notifyClass
            this.collapseKey = collapseKey
            this.payload = payload
            this.purpose = sealPurpose {
                this.label = label
                this.signLabel = signLabel
            }
            this.context = context
            this.disclosed.putAll(disclosed)
            when (fire) {
                is FireWhen.At -> this.fireAtMs = fire.ms
                is FireWhen.Silence -> this.silenceMs = fire.ms
                is FireWhen.SilenceOn -> {
                    // An empty channel would arm a plain silence timer that the messages never extend.
                    if (fire.channel.isEmpty()) {
                        throw TeisyncException(ErrorCode.ERROR_CODE_INVALID, "SilenceOn needs a channel")
                    }
                    this.silenceMs = fire.ms
                    this.extendOn = fire.channel
                }
            }
        }
        return com.teispace.teisync.proto.client.v1.ScheduleNotifyReply
            .parseFrom(call(Method.METHOD_SCHEDULE_NOTIFY, request))
            .dueMs
    }

    /**
     * The heartbeat of the account's scheduled notification [name]: a silence timer becomes due its silence from
     * now, or either kind moves to [fireAtMs] when given (a set time needs one). Returns when it is due. Fails with
     * NOT_FOUND once it fired or was cancelled. Needs `apiUrl`.
     */
    public suspend fun extendScheduled(name: String, fireAtMs: Long? = null): Long {
        val request = extendScheduledRequest {
            this.name = name
            this.fireAtMs = fireAtMs ?: 0L
        }
        return com.teispace.teisync.proto.client.v1.ExtendScheduledReply
            .parseFrom(call(Method.METHOD_EXTEND_SCHEDULED, request))
            .dueMs
    }

    /**
     * Cancels the account's scheduled notification [name], so it never goes out. Returns whether it was still armed
     * (false: it already fired, or was cancelled). Needs `apiUrl`.
     */
    public suspend fun cancelScheduled(name: String): Boolean =
        com.teispace.teisync.proto.client.v1.CancelScheduledReply
            .parseFrom(call(Method.METHOD_CANCEL_SCHEDULED, cancelScheduledRequest { this.name = name }))
            .cancelled

    /**
     * The account's armed scheduled notifications, whichever of its devices armed them, without what they send.
     * Needs `apiUrl`.
     */
    public suspend fun scheduled(): List<ScheduledNotify> =
        com.teispace.teisync.proto.client.v1.ScheduledReply
            .parseFrom(call(Method.METHOD_SCHEDULED, scheduledRequest {}))
            .scheduledList

    /**
     * Support operators' requests to act for this account (#191), newest first: pending ones to decide, and past ones
     * with when their access was last used. Needs `apiUrl` and the person's own sign-in.
     */
    public suspend fun supportRequests(): List<SupportRequest> =
        com.teispace.teisync.proto.client.v1.SupportRequestsReply
            .parseFrom(call(Method.METHOD_SUPPORT_REQUESTS, supportRequestsRequest {}))
            .requestsList

    /**
     * Approves a pending support request: its operator may act for this account, read-only unless it said otherwise,
     * until `endsMs`. Show the user who asks, why and for how long first. Needs `apiUrl`.
     */
    public suspend fun approveSupport(id: String) {
        call(Method.METHOD_APPROVE_SUPPORT, approveSupportRequest { this.id = id })
    }

    /** Turns a pending support request down. Needs `apiUrl`. */
    public suspend fun denySupport(id: String) {
        call(Method.METHOD_DENY_SUPPORT, denySupportRequest { this.id = id })
    }

    /** Ends a pending or active support request: its access is refused at once. Needs `apiUrl`. */
    public suspend fun revokeSupport(id: String) {
        call(Method.METHOD_REVOKE_SUPPORT, revokeSupportRequest { this.id = id })
    }

    /**
     * Registers where notifications reach this device, or updates it: the push target [id] (1 to 64 letters, digits,
     * `-`, `_` or `.`, such as `fcm`), set again with the same id whenever the platform hands the app a new token
     * (`FirebaseMessagingService.onNewToken`). [token] is the FCM registration token, the APNs device token as hex, or
     * a Web Push subscription as JSON; [topic] is the app's bundle id, for APNs only. At most 8 per device (CONFLICT
     * past that). Needs `apiUrl`.
     */
    public suspend fun setPushTarget(
        id: String,
        platform: PushPlatform,
        token: String,
        topic: String = "",
        kind: PushKind = PushKind.PUSH_KIND_DEVICE,
    ) {
        val request = setPushTargetRequest {
            this.id = id
            this.platform = platform
            this.token = token
            this.topic = topic
            this.kind = kind
        }
        call(Method.METHOD_SET_PUSH_TARGET, request)
    }

    /** Removes this device's push target [id]. Returns whether it was there. Needs `apiUrl`. */
    public suspend fun removePushTarget(id: String): Boolean =
        com.teispace.teisync.proto.client.v1.RemovePushTargetReply
            .parseFrom(call(Method.METHOD_REMOVE_PUSH_TARGET, removePushTargetRequest { this.id = id }))
            .removed

    /** This device's push targets, without their tokens. Needs `apiUrl`. */
    public suspend fun pushTargets(): List<PushTargetInfo> =
        com.teispace.teisync.proto.client.v1.PushTargetsReply
            .parseFrom(call(Method.METHOD_PUSH_TARGETS, pushTargetsRequest {}))
            .targetsList

    /**
     * Notifies members of [space] now ([to]: these account ids instead, 16 bytes each): the server pushes it to every
     * push target of each recipient's devices. In a private space [payload] is sealed here for the space's members
     * with [label], [context] and [signLabel], as [sealForSpace] seals; in any other space it goes as given.
     * [disclosed] holds plaintext fields the push itself shows (a `title`, a Live Activity's state). Fails with
     * NOT_FOUND while this device holds no key for a private space or doesn't know the space, FORBIDDEN when this
     * account or a recipient isn't an active member, RETRY over the account's notify rate and UNSUPPORTED when the
     * server sends no notifications. Needs `apiUrl`.
     */
    public suspend fun notify(
        space: ByteString,
        to: List<ByteString> = emptyList(),
        notifyClass: NotifyClass = NotifyClass.NOTIFY_CLASS_NORMAL,
        collapseKey: String = "",
        payload: ByteString = ByteString.EMPTY,
        label: String = "",
        context: ByteString = ByteString.EMPTY,
        disclosed: Map<String, Value> = emptyMap(),
        signLabel: String = "",
    ): Notified {
        val request = notifyRequest {
            this.space = space
            this.to.addAll(to)
            this.notifyClass = notifyClass
            this.collapseKey = collapseKey
            this.payload = payload
            this.purpose = sealPurpose {
                this.label = label
                this.signLabel = signLabel
            }
            this.context = context
            this.disclosed.putAll(disclosed)
        }
        return com.teispace.teisync.proto.client.v1.NotifyReply.parseFrom(call(Method.METHOD_NOTIFY, request))
    }

    /**
     * What a process that doesn't run the client needs to open pushes for [spaces] with the companion [openPush]: the
     * notice keys of each private space's newest [maxEpochs] epochs and the identities allowed to send there, and
     * nothing else of the spaces. Keep it as secret as the database key, make it again whenever the client syncs
     * (keys and members change), and delete it at sign-out. Local.
     */
    public suspend fun noticeBundle(spaces: List<ByteString>, maxEpochs: Int = 2): ByteString {
        val request = noticeBundleRequest {
            this.spaces.addAll(spaces)
            this.maxEpochs = maxEpochs
        }
        return com.teispace.teisync.proto.client.v1.NoticeBundleReply
            .parseFrom(call(Method.METHOD_NOTICE_BUNDLE, request))
            .bundle
    }

    /**
     * Opens a push that arrived for this account with this device's keys, in the app's process (a
     * `FirebaseMessagingService`): [push] is the push as JSON ([pushJson] for `RemoteMessage.data`), and [label],
     * [context] and [signLabel] the sender's. Local. Fails with INVALID when it isn't a teisync push, NOT_FOUND
     * without the key it needs, FORBIDDEN when the sender isn't a member and CORRUPT when it doesn't open.
     */
    public suspend fun openPush(
        push: ByteArray,
        label: String,
        context: ByteString = ByteString.EMPTY,
        signLabel: String = "",
    ): PushNotice = openPushWith(ByteString.EMPTY, push, label, context, signLabel)

    internal suspend fun openPushWith(
        bundle: ByteString,
        push: ByteArray,
        label: String,
        context: ByteString,
        signLabel: String,
    ): PushNotice {
        val request = openPushRequest {
            this.bundle = bundle
            this.push = ByteString.copyFrom(push)
            this.purpose = sealPurpose {
                this.label = label
                this.signLabel = signLabel
            }
            this.context = context
        }
        return com.teispace.teisync.proto.client.v1.OpenPushReply.parseFrom(call(Method.METHOD_OPEN_PUSH, request))
    }

    /**
     * Redeems an invite [code] (case, spaces and dashes don't matter): claims it for this account, once, and says what
     * it offers. An admin device of the space invites the account as soon as it is online; the invitation then shows
     * in [invitations] and [accept] joins. Fails with `NOT_FOUND` when the code is wrong, lapsed or revoked, and
     * `CONFLICT` when someone else used it. Needs the network.
     */
    public suspend fun redeemInvite(code: String): RedeemedInvite =
        RedeemInviteReply.parseFrom(call(Method.METHOD_REDEEM_INVITE, redeemInviteRequest { this.code = code }))

    // Derived ids

    /** The account id for [subject] at [issuer] in [tenant], as the server derives it. */
    public suspend fun accountId(tenant: ByteString, issuer: String, subject: String): ByteString =
        derive {
            account = DeriveIdRequestKt.accountOf {
                this.tenant = tenant
                this.issuer = issuer
                this.subject = subject
            }
        }

    /** An account's personal space: a device can write into it before it ever connects. */
    public suspend fun personalSpace(tenant: ByteString, account: ByteString): ByteString =
        derive {
            personalSpace = DeriveIdRequestKt.personalSpaceOf {
                this.tenant = tenant
                this.account = account
            }
        }

    /**
     * The one space of [kind] two accounts share (a direct-message thread, a shared ride): both sides derive the same
     * id without asking the server, whichever account comes first.
     */
    public suspend fun directSpace(tenant: ByteString, kind: String, a: ByteString, b: ByteString): ByteString =
        derive {
            directSpace = DeriveIdRequestKt.directSpaceOf {
                this.tenant = tenant
                this.kind = kind
                this.a = a
                this.b = b
            }
        }

    /**
     * The id of the one record for [key] in a collection of a space (settings rows, one-to-one chats): every device
     * derives the same id, so concurrent creates merge into one record.
     */
    public suspend fun recordId(space: ByteString, collection: String, key: ByteString): ByteString =
        derive {
            record = DeriveIdRequestKt.recordOf {
                this.space = space
                this.collection = collection
                this.key = key
            }
        }

    private suspend fun derive(kind: DeriveIdRequestKt.Dsl.() -> Unit): ByteString =
        DeriveIdReply.parseFrom(call(Method.METHOD_DERIVE_ID, deriveIdRequest(kind))).id
}
