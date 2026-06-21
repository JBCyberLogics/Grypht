#include <QApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QSystemTrayIcon>
#include <QMenu>
#include <QIcon>
#include <QTimer>

#include "controllers/BusClient.h"
#include "controllers/SystemController.h"
#include "controllers/ThreatController.h"
#include "controllers/ShieldController.h"
#include "controllers/SettingsController.h"

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName("Grypht Cognitive Security");
    app.setApplicationVersion("0.1.0");
    app.setOrganizationName("Grypht");

    BusClient busClient;
    QString socketPath = qEnvironmentVariable("GRYPHT_BUS_SOCKET", "/tmp/grypht_orchestrator.sock");
    busClient.connectToBus(socketPath);

    SystemController systemController(&busClient);
    ThreatController threatController(&busClient);
    ShieldController shieldController(&busClient);
    SettingsController settingsController(&busClient);

    QQmlApplicationEngine engine;
    QQmlContext *ctx = engine.rootContext();
    ctx->setContextProperty("systemController", &systemController);
    ctx->setContextProperty("threatController", &threatController);
    ctx->setContextProperty("shieldController", &shieldController);
    ctx->setContextProperty("settingsController", &settingsController);

    const QUrl url("qrc:/GryphtDashboard/MainWindow.qml");
    QObject::connect(
        &engine, &QQmlApplicationEngine::objectCreated,
        &app,
        [url](QObject *obj, const QUrl &objUrl) {
            if (!obj && url == objUrl)
                QCoreApplication::exit(-1);
        },
        Qt::QueuedConnection);
    engine.load(url);

    // System tray
    QSystemTrayIcon trayIcon(&app);
    trayIcon.setIcon(QIcon::fromTheme("security"));
    trayIcon.setToolTip("Grypht Cognitive Security");

    QMenu trayMenu;
    QAction *statusAction = trayMenu.addAction("Status: Starting...");
    statusAction->setEnabled(false);
    trayMenu.addSeparator();
    QAction *showAction = trayMenu.addAction("Show Dashboard");
    QAction *quitAction = trayMenu.addAction("Quit");

    trayIcon.setContextMenu(&trayMenu);
    trayIcon.show();

    QTimer trayTimer;
    QObject::connect(&trayTimer, &QTimer::timeout, [&]() {
        QString status = systemController.protectionStatus();
        statusAction->setText("Status: " + (status.isEmpty() ? "Unknown" : status));
        trayIcon.setToolTip("Grypht Cognitive Security — " + status);
    });
    trayTimer.start(5000);

    QObject::connect(showAction, &QAction::triggered, [&]() {
        // Bring window to front
        for (auto *w : app.topLevelWidgets()) {
            w->show();
            w->raise();
            w->activateWindow();
        }
    });
    QObject::connect(quitAction, &QAction::triggered, &app, &QApplication::quit);

    return app.exec();
}
