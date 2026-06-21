#include "BusClient.h"
#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>

BusClient::BusClient(QObject *parent)
    : QObject(parent), m_handle(-1), m_connected(false)
{
#ifdef Q_OS_LINUX
    QString libName = "libgrypht_dashboard_bridge.so";
#elif defined(Q_OS_MACOS)
    QString libName = "libgrypht_dashboard_bridge.dylib";
#else
    QString libName = "grypht_dashboard_bridge.dll";
#endif

    m_lib.setFileName(libName);
    if (!m_lib.load()) {
        qWarning() << "Failed to load bridge library:" << m_lib.errorString();
        return;
    }

    m_connect = reinterpret_cast<ConnectFn>(m_lib.resolve("grypht_dashboard_connect"));
    m_disconnect = reinterpret_cast<DisconnectFn>(m_lib.resolve("grypht_dashboard_disconnect"));
    m_getSystemState = reinterpret_cast<GetSystemStateFn>(m_lib.resolve("grypht_dashboard_get_system_state"));
    m_getThreats = reinterpret_cast<GetThreatsFn>(m_lib.resolve("grypht_dashboard_get_threats"));
    m_getThreatDetail = reinterpret_cast<GetThreatDetailFn>(m_lib.resolve("grypht_dashboard_get_threat_detail"));
    m_getUvmStatus = reinterpret_cast<GetUvmStatusFn>(m_lib.resolve("grypht_dashboard_get_uvm_status"));
    m_getDeceptionStatus = reinterpret_cast<GetDeceptionStatusFn>(m_lib.resolve("grypht_dashboard_get_deception_status"));
    m_getMutationStatus = reinterpret_cast<GetMutationStatusFn>(m_lib.resolve("grypht_dashboard_get_mutation_status"));
    m_getGanStatus = reinterpret_cast<GetGanStatusFn>(m_lib.resolve("grypht_dashboard_get_gan_status"));
    m_getResourceBreakdown = reinterpret_cast<GetResourceBreakdownFn>(m_lib.resolve("grypht_dashboard_get_resource_breakdown"));
    m_startSweep = reinterpret_cast<StartSweepFn>(m_lib.resolve("grypht_dashboard_start_sweep"));
    m_stopSweep = reinterpret_cast<StartStopFn>(m_lib.resolve("grypht_dashboard_stop_sweep"));
    m_pauseProtection = reinterpret_cast<PauseProtectionFn>(m_lib.resolve("grypht_dashboard_pause_protection"));
    m_resumeProtection = reinterpret_cast<StartStopFn>(m_lib.resolve("grypht_dashboard_resume_protection"));
    m_rotateDecoys = reinterpret_cast<StartStopFn>(m_lib.resolve("grypht_dashboard_rotate_decoys"));
    m_forceMutation = reinterpret_cast<StartStopFn>(m_lib.resolve("grypht_dashboard_force_mutation"));
    m_startGanTraining = reinterpret_cast<StartStopFn>(m_lib.resolve("grypht_dashboard_start_gan_training"));
    m_getConfig = reinterpret_cast<GetConfigFn>(m_lib.resolve("grypht_dashboard_get_config"));
    m_setConfig = reinterpret_cast<SetConfigFn>(m_lib.resolve("grypht_dashboard_set_config"));
    m_exportForensicReport = reinterpret_cast<ExportFn>(m_lib.resolve("grypht_dashboard_export_forensic_report"));
    m_exportDiagnostics = reinterpret_cast<ExportDiagFn>(m_lib.resolve("grypht_dashboard_export_diagnostics"));
    m_checkForUpdates = reinterpret_cast<GetSystemStateFn>(m_lib.resolve("grypht_dashboard_check_for_updates"));
    m_installUpdate = reinterpret_cast<StartStopFn>(m_lib.resolve("grypht_dashboard_install_update"));
    m_freeString = reinterpret_cast<FreeStringFn>(m_lib.resolve("grypht_dashboard_free_string"));
}

BusClient::~BusClient() {
    disconnectFromBus();
    if (m_lib.isLoaded()) {
        m_lib.unload();
    }
}

bool BusClient::connectToBus(const QString &socketPath) {
    if (!m_connect) return false;
    this->socketPath = socketPath;
    int result = m_connect(socketPath.toUtf8().constData());
    m_handle = result;
    m_connected = (result >= 0);
    return m_connected;
}

void BusClient::disconnectFromBus() {
    if (m_connected && m_disconnect) {
        m_disconnect(m_handle);
    }
    m_connected = false;
    m_handle = -1;
}

bool BusClient::isConnected() const {
    return m_connected;
}

QJsonObject BusClient::parseJson(char *jsonStr) {
    if (!jsonStr) return QJsonObject();
    QJsonDocument doc = QJsonDocument::fromJson(QByteArray(jsonStr));
    if (m_freeString) m_freeString(jsonStr);
    if (doc.isObject()) return doc.object();
    return QJsonObject();
}

QJsonArray BusClient::parseJsonArray(char *jsonStr) {
    if (!jsonStr) return QJsonArray();
    QJsonDocument doc = QJsonDocument::fromJson(QByteArray(jsonStr));
    if (m_freeString) m_freeString(jsonStr);
    if (doc.isArray()) return doc.array();
    return QJsonArray();
}

int BusClient::doAction(int result) {
    return result;
}

QJsonObject BusClient::getSystemState() {
    if (!m_getSystemState) return QJsonObject();
    return parseJson(m_getSystemState(m_handle));
}

QJsonArray BusClient::getThreats(uint32_t limit, uint32_t offset, const QString &severity, const QString &type, const QString &query) {
    if (!m_getThreats) return QJsonArray();
    QByteArray sBytes = severity.toUtf8();
    QByteArray tBytes = type.toUtf8();
    QByteArray qBytes = query.toUtf8();
    return parseJsonArray(m_getThreats(m_handle, limit, offset,
        sBytes.isEmpty() ? nullptr : sBytes.constData(),
        tBytes.isEmpty() ? nullptr : tBytes.constData(),
        qBytes.isEmpty() ? nullptr : qBytes.constData()));
}

QJsonObject BusClient::getThreatDetail(const QString &threatId) {
    if (!m_getThreatDetail) return QJsonObject();
    return parseJson(m_getThreatDetail(m_handle, threatId.toUtf8().constData()));
}

QJsonArray BusClient::getUvmStatus() {
    if (!m_getUvmStatus) return QJsonArray();
    return parseJsonArray(m_getUvmStatus(m_handle));
}

QJsonObject BusClient::getDeceptionStatus() {
    if (!m_getDeceptionStatus) return QJsonObject();
    return parseJson(m_getDeceptionStatus(m_handle));
}

QJsonObject BusClient::getMutationStatus() {
    if (!m_getMutationStatus) return QJsonObject();
    return parseJson(m_getMutationStatus(m_handle));
}

QJsonObject BusClient::getGanStatus() {
    if (!m_getGanStatus) return QJsonObject();
    return parseJson(m_getGanStatus(m_handle));
}

QJsonObject BusClient::getResourceBreakdown() {
    if (!m_getResourceBreakdown) return QJsonObject();
    return parseJson(m_getResourceBreakdown(m_handle));
}

int BusClient::startSweep(bool full) {
    if (!m_startSweep) return -1;
    return doAction(m_startSweep(m_handle, full ? 1 : 0));
}

int BusClient::stopSweep() {
    if (!m_stopSweep) return -1;
    return doAction(m_stopSweep(m_handle));
}

int BusClient::pauseProtection(uint32_t minutes) {
    if (!m_pauseProtection) return -1;
    return doAction(m_pauseProtection(m_handle, minutes));
}

int BusClient::resumeProtection() {
    if (!m_resumeProtection) return -1;
    return doAction(m_resumeProtection(m_handle));
}

int BusClient::rotateDecoys() {
    if (!m_rotateDecoys) return -1;
    return doAction(m_rotateDecoys(m_handle));
}

int BusClient::forceMutation() {
    if (!m_forceMutation) return -1;
    return doAction(m_forceMutation(m_handle));
}

int BusClient::startGanTraining() {
    if (!m_startGanTraining) return -1;
    return doAction(m_startGanTraining(m_handle));
}

QJsonObject BusClient::getConfig(const QString &key) {
    if (!m_getConfig) return QJsonObject();
    return parseJson(m_getConfig(m_handle, key.toUtf8().constData()));
}

int BusClient::setConfig(const QString &key, const QString &value) {
    if (!m_setConfig) return -1;
    return doAction(m_setConfig(m_handle, key.toUtf8().constData(), value.toUtf8().constData()));
}

int BusClient::exportForensicReport(const QString &threatId, const QString &path) {
    if (!m_exportForensicReport) return -1;
    return doAction(m_exportForensicReport(m_handle, threatId.toUtf8().constData(), path.toUtf8().constData()));
}

int BusClient::exportDiagnostics(const QString &path) {
    if (!m_exportDiagnostics) return -1;
    return doAction(m_exportDiagnostics(m_handle, path.toUtf8().constData()));
}

QJsonObject BusClient::checkForUpdates() {
    if (!m_checkForUpdates) return QJsonObject();
    return parseJson(m_checkForUpdates(m_handle));
}

int BusClient::installUpdate() {
    if (!m_installUpdate) return -1;
    return doAction(m_installUpdate(m_handle));
}
