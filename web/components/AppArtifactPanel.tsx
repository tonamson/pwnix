'use client';

import {useCallback, useEffect, useRef, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Input,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Textarea,
  useToast,
} from '@/components/ui';
import {
  createAppAuthorization,
  createMobileDevice,
  createPlatformTarget,
  listPlatformTargetsForEngagement,
  uploadAppArtifact,
} from '@/lib/api';
import {formatBytes, formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {
  ARTIFACT_TARGET_KINDS,
  TARGET_KIND_LABEL_KEYS,
  artifactUploadErrorKey,
  artifactUploadValidation,
  statusLabelKey,
} from '@/lib/v4Platform.mjs';
import type {
  AppArtifact,
  MobileAppAuthorization,
  MobileDevice,
  PlatformTarget,
} from '@/lib/types';

type AppArtifactPanelProps = {
  engagementId: string;
};

export default function AppArtifactPanel({engagementId}: AppArtifactPanelProps) {
  const t = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [targetKind, setTargetKind] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [authorizationNote, setAuthorizationNote] = useState('');
  const [packageId, setPackageId] = useState('');
  const [bundleId, setBundleId] = useState('');
  const [version, setVersion] = useState('');
  const [formErrors, setFormErrors] = useState<Record<string, string>>({});
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState('');
  const [artifact, setArtifact] = useState<AppArtifact | null>(null);

  const [targets, setTargets] = useState<PlatformTarget[]>([]);
  const [targetsLoaded, setTargetsLoaded] = useState(false);
  const [targetsLoading, setTargetsLoading] = useState(true);
  const [targetsError, setTargetsError] = useState('');
  const [targetsTick, setTargetsTick] = useState(0);

  const [targetKindDraft, setTargetKindDraft] = useState('mobile_android');
  const [targetName, setTargetName] = useState('');
  const [targetPlatform, setTargetPlatform] = useState('');
  const [targetEndpoint, setTargetEndpoint] = useState('');
  const [targetPackage, setTargetPackage] = useState('');
  const [targetArtifactId, setTargetArtifactId] = useState('');
  const [targetDeviceId, setTargetDeviceId] = useState('');
  const [targetAuthNote, setTargetAuthNote] = useState('');
  const [targetFormError, setTargetFormError] = useState('');
  const [targetCreating, setTargetCreating] = useState(false);

  const [devicePlatform, setDevicePlatform] = useState('');
  const [deviceProfile, setDeviceProfile] = useState('');
  const [deviceEndpoint, setDeviceEndpoint] = useState('');
  const [deviceAdbSerial, setDeviceAdbSerial] = useState('');
  const [deviceUdid, setDeviceUdid] = useState('');
  const [deviceAuthNote, setDeviceAuthNote] = useState('');
  const [deviceFormError, setDeviceFormError] = useState('');
  const [deviceBusy, setDeviceBusy] = useState(false);
  const [devices, setDevices] = useState<MobileDevice[]>([]);

  const [authArtifactId, setAuthArtifactId] = useState('');
  const [authPlatform, setAuthPlatform] = useState('');
  const [authPackageId, setAuthPackageId] = useState('');
  const [authBundleId, setAuthBundleId] = useState('');
  const [authNote, setAuthNote] = useState('');
  const [authFormError, setAuthFormError] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [authorizations, setAuthorizations] = useState<MobileAppAuthorization[]>([]);

  function targetKindText(value: string): string {
    const key = TARGET_KIND_LABEL_KEYS[value];
    return key ? t(key) : humanizeEnum(value);
  }

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? t(key) : humanizeEnum(value);
  }

  const loadTargets = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setTargets([]);
        setTargetsLoaded(true);
        setTargetsLoading(false);
        setTargetsError('');
        return;
      }
      setTargetsLoading(true);
      try {
        const rows = await listPlatformTargetsForEngagement(engagementId, {signal});
        if (signal?.aborted) return;
        setTargets(Array.isArray(rows) ? rows : []);
        setTargetsError('');
        setTargetsLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setTargetsError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setTargetsLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadTargets(controller.signal);
    return () => controller.abort();
  }, [ready, loadTargets, targetsTick]);

  async function handleUpload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const errors = artifactUploadValidation({
      target_kind: targetKind,
      file,
      authorization_note: authorizationNote,
    });
    setFormErrors(errors);
    if (Object.keys(errors).length > 0 || !file) return;
    setUploading(true);
    setUploadError('');
    try {
      const created = await uploadAppArtifact({
        engagement_id: engagementId,
        target_kind: targetKind,
        authorization_note: authorizationNote.trim(),
        file,
        package_id: packageId.trim() || undefined,
        bundle_id: bundleId.trim() || undefined,
        version: version.trim() || undefined,
      });
      setArtifact(created);
      setAuthArtifactId(created.id);
      setTargetArtifactId(created.id);
      setFile(null);
      setAuthorizationNote('');
      setPackageId('');
      setBundleId('');
      setVersion('');
      if (fileInputRef.current) fileInputRef.current.value = '';
      toast({title: t('artifactUploaded'), tone: 'success'});
    } catch (err) {
      const errorKey = artifactUploadErrorKey(err);
      setUploadError(errorKey ? t(errorKey) : errorMessage(err));
    } finally {
      setUploading(false);
    }
  }

  async function handleCreateTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!targetName.trim()) {
      setTargetFormError(t('targetNameRequired'));
      return;
    }
    if (!targetAuthNote.trim()) {
      setTargetFormError(t('targetAuthNoteRequired'));
      return;
    }
    setTargetCreating(true);
    setTargetFormError('');
    try {
      await createPlatformTarget(engagementId, {
        target_kind: targetKindDraft,
        name: targetName.trim(),
        platform: targetPlatform.trim(),
        endpoint: targetEndpoint.trim(),
        package_id: targetPackage.trim(),
        artifact_id: targetArtifactId.trim(),
        device_id: targetDeviceId.trim(),
        authorization_note: targetAuthNote.trim(),
      });
      setTargetName('');
      setTargetPlatform('');
      setTargetEndpoint('');
      setTargetPackage('');
      setTargetArtifactId('');
      setTargetDeviceId('');
      setTargetAuthNote('');
      toast({title: t('targetCreated'), tone: 'success'});
      await loadTargets();
    } catch (err) {
      setTargetFormError(errorMessage(err));
    } finally {
      setTargetCreating(false);
    }
  }

  async function handleRegisterDevice(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!devicePlatform.trim()) {
      setDeviceFormError(t('devicePlatformRequired'));
      return;
    }
    if (!deviceAuthNote.trim()) {
      setDeviceFormError(t('deviceAuthNoteRequired'));
      return;
    }
    setDeviceBusy(true);
    setDeviceFormError('');
    try {
      const created = await createMobileDevice(engagementId, {
        platform: devicePlatform.trim(),
        profile: deviceProfile.trim(),
        endpoint: deviceEndpoint.trim(),
        adb_serial: deviceAdbSerial.trim(),
        device_udid: deviceUdid.trim(),
        authorization_note: deviceAuthNote.trim(),
      });
      setDevices((current) => [created, ...current.filter((item) => item.id !== created.id)]);
      setDevicePlatform('');
      setDeviceProfile('');
      setDeviceEndpoint('');
      setDeviceAdbSerial('');
      setDeviceUdid('');
      setDeviceAuthNote('');
      toast({title: t('deviceRegistered'), tone: 'success'});
    } catch (err) {
      setDeviceFormError(errorMessage(err));
    } finally {
      setDeviceBusy(false);
    }
  }

  async function handleCreateAuthorization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!authArtifactId.trim()) {
      setAuthFormError(t('appAuthArtifactRequired'));
      return;
    }
    if (!authPlatform.trim()) {
      setAuthFormError(t('appAuthPlatformRequired'));
      return;
    }
    if (!authPackageId.trim() && !authBundleId.trim()) {
      setAuthFormError(t('appAuthIdentityRequired'));
      return;
    }
    if (!authNote.trim()) {
      setAuthFormError(t('appAuthNoteRequired'));
      return;
    }
    setAuthBusy(true);
    setAuthFormError('');
    try {
      const created = await createAppAuthorization(engagementId, {
        artifact_id: authArtifactId.trim(),
        platform: authPlatform.trim(),
        package_id: authPackageId.trim(),
        bundle_id: authBundleId.trim(),
        authorization_note: authNote.trim(),
      });
      setAuthorizations((current) => [
        created,
        ...current.filter((item) => item.id !== created.id),
      ]);
      setAuthNote('');
      setAuthPackageId('');
      setAuthBundleId('');
      toast({title: t('appAuthCreated'), tone: 'success'});
    } catch (err) {
      setAuthFormError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  }

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-52" />
      </div>
    );
  }

  return (
    <section className="space-y-4" aria-labelledby="platform-artifact-heading">
      <h2 id="platform-artifact-heading" className="text-lg font-semibold text-text">
        {t('artifactTitle')}
      </h2>
      <p className="text-sm text-muted">{t('artifactHint')}</p>

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('artifactFormTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <form onSubmit={handleUpload} noValidate className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="app-artifact-target-kind" className="text-xs font-medium text-muted">
                  {t('artifactTargetKind')}
                </label>
                <Select
                  id="app-artifact-target-kind"
                  value={targetKind}
                  onChange={(event) => {
                    setTargetKind(event.target.value);
                    setFormErrors((current) => ({...current, target_kind: ''}));
                  }}
                  aria-invalid={formErrors.target_kind ? true : undefined}
                >
                  <option value="">{t('selectOption')}</option>
                  {ARTIFACT_TARGET_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {targetKindText(kind)}
                    </option>
                  ))}
                </Select>
                {formErrors.target_kind ? (
                  <p role="alert" className="text-xs text-danger">
                    {t(formErrors.target_kind)}
                  </p>
                ) : null}
              </div>
              <div className="space-y-1">
                <label htmlFor="app-artifact-file" className="text-xs font-medium text-muted">
                  {t('artifactFile')}
                </label>
                <Input
                  ref={fileInputRef}
                  id="app-artifact-file"
                  type="file"
                  onChange={(event) => {
                    setFile(event.target.files?.[0] ?? null);
                    setFormErrors((current) => ({...current, file: ''}));
                  }}
                  aria-invalid={formErrors.file ? true : undefined}
                />
                {formErrors.file ? (
                  <p role="alert" className="text-xs text-danger">
                    {t(formErrors.file)}
                  </p>
                ) : null}
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor="app-artifact-note" className="text-xs font-medium text-muted">
                {t('artifactAuthorizationNote')}
              </label>
              <Textarea
                id="app-artifact-note"
                rows={2}
                value={authorizationNote}
                onChange={(event) => {
                  setAuthorizationNote(event.target.value);
                  setFormErrors((current) => ({...current, authorization_note: ''}));
                }}
                placeholder={t('artifactNotePlaceholder')}
                aria-invalid={formErrors.authorization_note ? true : undefined}
              />
              {formErrors.authorization_note ? (
                <p role="alert" className="text-xs text-danger">
                  {t(formErrors.authorization_note)}
                </p>
              ) : null}
            </div>

            <div className="grid gap-3 sm:grid-cols-3">
              <div className="space-y-1">
                <label htmlFor="app-artifact-package" className="text-xs font-medium text-muted">
                  {t('artifactPackageId')}
                </label>
                <Input
                  id="app-artifact-package"
                  value={packageId}
                  onChange={(event) => setPackageId(event.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="app-artifact-bundle" className="text-xs font-medium text-muted">
                  {t('artifactBundleId')}
                </label>
                <Input
                  id="app-artifact-bundle"
                  value={bundleId}
                  onChange={(event) => setBundleId(event.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="app-artifact-version" className="text-xs font-medium text-muted">
                  {t('artifactVersion')}
                </label>
                <Input
                  id="app-artifact-version"
                  value={version}
                  onChange={(event) => setVersion(event.target.value)}
                />
              </div>
            </div>

            {uploadError ? (
              <p role="alert" className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger">
                {uploadError}
              </p>
            ) : null}

            <Button type="submit" loading={uploading}>
              {uploading ? t('artifactUploading') : t('artifactUpload')}
            </Button>
          </form>

          {artifact ? (
            <div className="rounded-none border border-border bg-surface-2/40 p-3">
              <div className="mb-2 text-sm font-semibold text-text">{t('artifactResultTitle')}</div>
              <dl className="grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-3">
                <div>
                  <dt className="text-muted">{t('artifactFilename')}</dt>
                  <dd className="break-all text-text">{artifact.filename}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('artifactKind')}</dt>
                  <dd className="text-text">{artifact.kind}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('artifactTargetKindLabel')}</dt>
                  <dd className="text-text">{targetKindText(artifact.target_kind)}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('artifactStatus')}</dt>
                  <dd>
                    <Badge tone={statusTone(artifact.status)}>{statusText(artifact.status)}</Badge>
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">{t('artifactTrust')}</dt>
                  <dd className="text-text">{artifact.trust}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('artifactSize')}</dt>
                  <dd className="text-text">{formatBytes(artifact.size_bytes, locale)}</dd>
                </div>
                <div className="sm:col-span-2 lg:col-span-3">
                  <dt className="text-muted">{t('artifactSha')}</dt>
                  <dd className="break-all font-mono text-text">{artifact.sha256}</dd>
                </div>
                <div>
                  <dt className="text-muted">{t('artifactCreated')}</dt>
                  <dd className="text-text">
                    {artifact.created_at ? formatDateTimeLocal(artifact.created_at, locale) : '—'}
                  </dd>
                </div>
              </dl>
            </div>
          ) : (
            <p className="text-xs text-muted">{t('artifactEmpty')}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('targetsTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('targetsHint')}</p>
        </CardHeader>
        <CardContent className="space-y-4">
          {targetsError ? (
            <ErrorState
              title={t('targetsLoadErrorTitle')}
              message={targetsError}
              onRetry={() => setTargetsTick((value) => value + 1)}
            />
          ) : !targetsLoaded || (targetsLoading && targets.length === 0) ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-20" />
            </div>
          ) : targets.length === 0 ? (
            <EmptyState title={t('targetsEmpty')} />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('targetName')}</TableHead>
                  <TableHead>{t('artifactTargetKind')}</TableHead>
                  <TableHead>{t('targetPlatform')}</TableHead>
                  <TableHead>{t('targetArtifactId')}</TableHead>
                  <TableHead>{t('targetDeviceId')}</TableHead>
                  <TableHead>{t('artifactStatus')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {targets.map((target) => (
                  <TableRow key={target.id}>
                    <TableCell>
                      <div className="font-medium text-text">{target.name}</div>
                      <div className="break-all font-mono text-xs text-muted">{target.id}</div>
                    </TableCell>
                    <TableCell className="text-xs">{targetKindText(target.target_kind)}</TableCell>
                    <TableCell className="text-xs">{target.platform || '—'}</TableCell>
                    <TableCell className="break-all font-mono text-xs">{target.artifact_id || '—'}</TableCell>
                    <TableCell className="break-all font-mono text-xs">{target.device_id || '—'}</TableCell>
                    <TableCell>
                      <Badge tone={statusTone(target.status)}>{statusText(target.status)}</Badge>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}

          <form onSubmit={handleCreateTarget} noValidate className="space-y-3 rounded-none border border-border bg-surface-2/40 p-3">
            <div className="text-sm font-semibold text-text">{t('targetCreate')}</div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1">
                <label htmlFor="platform-target-kind" className="text-xs font-medium text-muted">
                  {t('artifactTargetKind')}
                </label>
                <Select
                  id="platform-target-kind"
                  value={targetKindDraft}
                  onChange={(event) => setTargetKindDraft(event.target.value)}
                >
                  {ARTIFACT_TARGET_KINDS.map((kind) => (
                    <option key={kind} value={kind}>
                      {targetKindText(kind)}
                    </option>
                  ))}
                </Select>
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-target-name" className="text-xs font-medium text-muted">
                  {t('targetName')}
                </label>
                <Input id="platform-target-name" value={targetName} onChange={(event) => setTargetName(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-target-platform" className="text-xs font-medium text-muted">
                  {t('targetPlatform')}
                </label>
                <Input id="platform-target-platform" value={targetPlatform} onChange={(event) => setTargetPlatform(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-target-endpoint" className="text-xs font-medium text-muted">
                  {t('targetEndpoint')}
                </label>
                <Input id="platform-target-endpoint" value={targetEndpoint} onChange={(event) => setTargetEndpoint(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-target-package" className="text-xs font-medium text-muted">
                  {t('targetPackageId')}
                </label>
                <Input id="platform-target-package" value={targetPackage} onChange={(event) => setTargetPackage(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-target-artifact" className="text-xs font-medium text-muted">
                  {t('targetArtifactId')}
                </label>
                <Input id="platform-target-artifact" value={targetArtifactId} onChange={(event) => setTargetArtifactId(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-target-device" className="text-xs font-medium text-muted">
                  {t('targetDeviceId')}
                </label>
                <Input id="platform-target-device" value={targetDeviceId} onChange={(event) => setTargetDeviceId(event.target.value)} />
              </div>
              <div className="space-y-1 sm:col-span-2 lg:col-span-4">
                <label htmlFor="platform-target-note" className="text-xs font-medium text-muted">
                  {t('targetAuthorizationNote')}
                </label>
                <Input id="platform-target-note" value={targetAuthNote} onChange={(event) => setTargetAuthNote(event.target.value)} />
              </div>
            </div>
            {targetFormError ? (
              <p role="alert" className="text-xs text-danger">
                {targetFormError}
              </p>
            ) : null}
            <Button type="submit" variant="secondary" size="sm" loading={targetCreating}>
              {targetCreating ? t('targetCreating') : t('targetCreate')}
            </Button>
          </form>
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('devicesTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('devicesHint')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            {devices.length === 0 ? (
              <EmptyState title={t('devicesEmpty')} />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('devicePlatform')}</TableHead>
                    <TableHead>{t('deviceProfile')}</TableHead>
                    <TableHead>{t('deviceAdbSerial')}</TableHead>
                    <TableHead>{t('artifactStatus')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {devices.map((device) => (
                    <TableRow key={device.id}>
                      <TableCell className="text-xs">{device.platform}</TableCell>
                      <TableCell className="text-xs">{device.profile || '—'}</TableCell>
                      <TableCell className="font-mono text-xs">{device.adb_serial || device.device_udid || '—'}</TableCell>
                      <TableCell>
                        <Badge tone={statusTone(device.status)}>{statusText(device.status)}</Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}

            <form onSubmit={handleRegisterDevice} noValidate className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="platform-device-platform" className="text-xs font-medium text-muted">
                    {t('devicePlatform')}
                  </label>
                  <Input id="platform-device-platform" value={devicePlatform} onChange={(event) => setDevicePlatform(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-device-profile" className="text-xs font-medium text-muted">
                    {t('deviceProfile')}
                  </label>
                  <Input id="platform-device-profile" value={deviceProfile} onChange={(event) => setDeviceProfile(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-device-endpoint" className="text-xs font-medium text-muted">
                    {t('deviceEndpoint')}
                  </label>
                  <Input id="platform-device-endpoint" value={deviceEndpoint} onChange={(event) => setDeviceEndpoint(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-device-serial" className="text-xs font-medium text-muted">
                    {t('deviceAdbSerial')}
                  </label>
                  <Input id="platform-device-serial" value={deviceAdbSerial} onChange={(event) => setDeviceAdbSerial(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-device-udid" className="text-xs font-medium text-muted">
                    {t('deviceUdid')}
                  </label>
                  <Input id="platform-device-udid" value={deviceUdid} onChange={(event) => setDeviceUdid(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-device-note" className="text-xs font-medium text-muted">
                    {t('deviceAuthorizationNote')}
                  </label>
                  <Input id="platform-device-note" value={deviceAuthNote} onChange={(event) => setDeviceAuthNote(event.target.value)} />
                </div>
              </div>
              {deviceFormError ? (
                <p role="alert" className="text-xs text-danger">
                  {deviceFormError}
                </p>
              ) : null}
              <Button type="submit" variant="secondary" size="sm" loading={deviceBusy}>
                {deviceBusy ? t('deviceRegistering') : t('deviceRegister')}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('appAuthTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('appAuthHint')}</p>
          </CardHeader>
          <CardContent className="space-y-4">
            {authorizations.length === 0 ? (
              <EmptyState title={t('appAuthEmpty')} />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('appAuthArtifact')}</TableHead>
                    <TableHead>{t('appAuthPlatform')}</TableHead>
                    <TableHead>{t('appAuthPackageId')}</TableHead>
                    <TableHead>{t('artifactStatus')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {authorizations.map((auth) => (
                    <TableRow key={auth.id}>
                      <TableCell className="break-all font-mono text-xs">{auth.artifact_id}</TableCell>
                      <TableCell className="text-xs">{auth.platform}</TableCell>
                      <TableCell className="text-xs">{auth.package_id || auth.bundle_id || '—'}</TableCell>
                      <TableCell>
                        <Badge tone={statusTone(auth.status)}>{statusText(auth.status)}</Badge>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}

            <form onSubmit={handleCreateAuthorization} noValidate className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="platform-auth-artifact" className="text-xs font-medium text-muted">
                    {t('appAuthArtifact')}
                  </label>
                  <Input id="platform-auth-artifact" value={authArtifactId} onChange={(event) => setAuthArtifactId(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-auth-platform" className="text-xs font-medium text-muted">
                    {t('appAuthPlatform')}
                  </label>
                  <Input id="platform-auth-platform" value={authPlatform} onChange={(event) => setAuthPlatform(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-auth-package" className="text-xs font-medium text-muted">
                    {t('appAuthPackageId')}
                  </label>
                  <Input id="platform-auth-package" value={authPackageId} onChange={(event) => setAuthPackageId(event.target.value)} />
                </div>
                <div className="space-y-1">
                  <label htmlFor="platform-auth-bundle" className="text-xs font-medium text-muted">
                    {t('appAuthBundleId')}
                  </label>
                  <Input id="platform-auth-bundle" value={authBundleId} onChange={(event) => setAuthBundleId(event.target.value)} />
                </div>
                <div className="space-y-1 sm:col-span-2">
                  <label htmlFor="platform-auth-note" className="text-xs font-medium text-muted">
                    {t('appAuthNote')}
                  </label>
                  <Input id="platform-auth-note" value={authNote} onChange={(event) => setAuthNote(event.target.value)} />
                </div>
              </div>
              {authFormError ? (
                <p role="alert" className="text-xs text-danger">
                  {authFormError}
                </p>
              ) : null}
              <Button type="submit" variant="secondary" size="sm" loading={authBusy}>
                {authBusy ? t('appAuthCreating') : t('appAuthCreate')}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </section>
  );
}
