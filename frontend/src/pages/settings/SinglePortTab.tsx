import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Divider, Input, InputNumber, Switch, Typography } from 'antd';

import type { AllSetting } from '@/models/setting';
import { SettingListItem } from '@/components/ui';

interface SinglePortTabProps {
  allSetting: AllSetting;
  updateSetting: (patch: Partial<AllSetting>) => void;
}

function normalizePath(path: string): string {
  let value = (path || '/').trim();
  if (!value.startsWith('/')) value = `/${value}`;
  if (!value.endsWith('/')) value = `${value}/`;
  return value;
}

export default function SinglePortTab({ allSetting, updateSetting }: SinglePortTabProps) {
  const { t } = useTranslation();

  const publicHost = useMemo(() => {
    const domain = (allSetting.singlePortDomain || '')
      .trim()
      .replace(/^https?:\/\//, '')
      .replace(/\/.*$/, '');
    if (domain) return domain;
    if (typeof window !== 'undefined' && window.location.hostname) return window.location.hostname;
    return 'server-ip';
  }, [allSetting.singlePortDomain]);

  const publicPort = useMemo(() => {
    const port = Number(allSetting.singlePort) || 443;
    return port === 443 ? '' : `:${port}`;
  }, [allSetting.singlePort]);

  const panelUrl = `https://${publicHost}${publicPort}${normalizePath(allSetting.webBasePath)}`;

  const subUrl = `https://${publicHost}${publicPort}${normalizePath(allSetting.subPath)}`;

  return (
    <>
      <Alert
        type="info"
        showIcon
        style={{ margin: '12px 20px' }}
        title={t('pages.settings.singlePortIntro')}
      />

      <SettingListItem
        paddings="small"
        title={t('pages.settings.singlePortEnable')}
        description={t('pages.settings.singlePortEnableDesc')}
      >
        <Switch
          checked={allSetting.singlePortEnable}
          onChange={(v) => updateSetting({ singlePortEnable: v })}
        />
      </SettingListItem>

      {allSetting.singlePortEnable && (
        <>
          <SettingListItem
            paddings="small"
            title={t('pages.settings.singlePortPort')}
            description={t('pages.settings.singlePortPortDesc')}
          >
            <InputNumber
              min={1}
              max={65535}
              value={allSetting.singlePort}
              onChange={(value) => updateSetting({ singlePort: Number(value) || 443 })}
              style={{ width: '100%' }}
            />
          </SettingListItem>

          <SettingListItem
            paddings="small"
            title={t('pages.settings.singlePortDomain')}
            description={t('pages.settings.singlePortDomainDesc')}
          >
            <Input
              value={allSetting.singlePortDomain}
              placeholder="panel.example.com"
              onChange={(e) => updateSetting({ singlePortDomain: e.target.value })}
            />
          </SettingListItem>

          <SettingListItem
            paddings="small"
            title={t('pages.settings.singlePortBindLocal')}
            description={t('pages.settings.singlePortBindLocalDesc')}
          >
            <Switch
              checked={allSetting.singlePortBindLocal}
              onChange={(v) => updateSetting({ singlePortBindLocal: v })}
            />
          </SettingListItem>

          <Divider titlePlacement="left" style={{ margin: '8px 20px' }}>
            {t('pages.settings.singlePortTls')}
          </Divider>

          <SettingListItem
            paddings="small"
            title={t('pages.settings.singlePortCertFile')}
            description={t('pages.settings.singlePortCertFileDesc')}
          >
            <Input
              value={allSetting.singlePortCertFile}
              placeholder="/path/fullchain.pem"
              onChange={(e) => updateSetting({ singlePortCertFile: e.target.value })}
            />
          </SettingListItem>

          <SettingListItem
            paddings="small"
            title={t('pages.settings.singlePortKeyFile')}
            description={t('pages.settings.singlePortKeyFileDesc')}
          >
            <Input
              value={allSetting.singlePortKeyFile}
              placeholder="/path/privkey.pem"
              onChange={(e) => updateSetting({ singlePortKeyFile: e.target.value })}
            />
          </SettingListItem>

          <Alert
            type="warning"
            showIcon
            style={{ margin: '12px 20px' }}
            title={t('pages.settings.singlePortTlsNote')}
          />

          <div style={{ margin: '12px 20px' }}>
            <Typography.Paragraph style={{ marginBottom: 8 }}>
              <b>{t('pages.settings.singlePortPanelUrl')}:</b>{' '}
              <Typography.Text copyable={{ text: panelUrl }}>{panelUrl}</Typography.Text>
            </Typography.Paragraph>
            {allSetting.subEnable && (
              <Typography.Paragraph style={{ marginBottom: 8 }}>
                <b>{t('pages.settings.singlePortSubUrl')}:</b>{' '}
                <Typography.Text copyable={{ text: subUrl }}>{subUrl}</Typography.Text>
              </Typography.Paragraph>
            )}
          </div>

          <Alert
            type="info"
            showIcon
            style={{ margin: '12px 20px' }}
            title={t('pages.settings.singlePortAfterSave')}
          />
        </>
      )}
    </>
  );
}
