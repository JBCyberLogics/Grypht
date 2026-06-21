#ifndef SETTINGSCONTROLLER_H
#define SETTINGSCONTROLLER_H

#include <QObject>
#include <QJsonObject>
#include <QJsonArray>

#include "BusClient.h"

class SettingsController : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString currentSection READ currentSection WRITE setCurrentSection NOTIFY sectionChanged)
    Q_PROPERTY(QJsonObject generalConfig READ generalConfig NOTIFY configChanged)
    Q_PROPERTY(QJsonObject cloudConfig READ cloudConfig NOTIFY configChanged)
    Q_PROPERTY(QJsonObject notificationsConfig READ notificationsConfig NOTIFY configChanged)
    Q_PROPERTY(QJsonObject sweepConfig READ sweepConfig NOTIFY configChanged)
    Q_PROPERTY(QJsonObject integrationsConfig READ integrationsConfig NOTIFY configChanged)
    Q_PROPERTY(QJsonObject updateStatus READ updateStatus NOTIFY updateChanged)
    Q_PROPERTY(QJsonArray whitelist READ whitelist NOTIFY configChanged)
    Q_PROPERTY(QJsonObject systemInfo READ systemInfo NOTIFY configChanged)

public:
    explicit SettingsController(BusClient *bus, QObject *parent = nullptr);

    QString currentSection() const;
    void setCurrentSection(const QString &section);
    QJsonObject generalConfig() const;
    QJsonObject cloudConfig() const;
    QJsonObject notificationsConfig() const;
    QJsonObject sweepConfig() const;
    QJsonObject integrationsConfig() const;
    QJsonObject updateStatus() const;
    QJsonArray whitelist() const;
    QJsonObject systemInfo() const;

    Q_INVOKABLE void refreshConfig();
    Q_INVOKABLE int saveConfig(const QString &key, const QString &value);
    Q_INVOKABLE void checkUpdates();
    Q_INVOKABLE int installUpdate();
    Q_INVOKABLE int exportDiagnostics(const QString &path);

signals:
    void sectionChanged();
    void configChanged();
    void updateChanged();

private:
    BusClient *m_bus;
    QString m_currentSection;
    QJsonObject m_generalConfig;
    QJsonObject m_cloudConfig;
    QJsonObject m_notificationsConfig;
    QJsonObject m_sweepConfig;
    QJsonObject m_integrationsConfig;
    QJsonObject m_updateStatus;
    QJsonArray m_whitelist;
    QJsonObject m_systemInfo;
};

#endif
