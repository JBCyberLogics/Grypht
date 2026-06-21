import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    color: "#0A0E17"

    RowLayout {
        anchors.fill: parent
        anchors.margins: 24
        spacing: 24

        // Navigation sidebar
        Rectangle {
            Layout.preferredWidth: 180
            Layout.fillHeight: true
            color: "#11161D"
            radius: 12

            ColumnLayout {
                anchors.fill: parent; anchors.margins: 8
                Repeater {
                    model: ["General", "Cloud", "Whitelist", "Notifications", "Sweep", "Integrations", "Updates", "About"]
                    Rectangle {
                        Layout.fillWidth: true; height: 36
                        color: settingsController.currentSection === modelData.toLowerCase() ? "#1A1F2B" : "transparent"
                        radius: 6
                        Text {
                            anchors.centerIn: parent
                            text: modelData; color: "#E0E4EA"
                        }
                        MouseArea {
                            anchors.fill: parent
                            onClicked: settingsController.currentSection = modelData.toLowerCase()
                        }
                    }
                }
            }
        }

        // Content area
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            color: "#11161D"
            radius: 12

            ColumnLayout {
                anchors.fill: parent; anchors.margins: 24
                spacing: 16

                // Section header + action buttons
                RowLayout {
                    Layout.fillWidth: true
                    Text {
                        text: settingsController.currentSection.charAt(0).toUpperCase() + settingsController.currentSection.slice(1)
                        color: "#E0E4EA"; font.pixelSize: 20; font.bold: true
                    }
                    Item { Layout.fillWidth: true }
                    Button {
                        text: "Save"; visible: settingsController.currentSection !== "updates" && settingsController.currentSection !== "about"
                    }
                }

                // Section content
                StackLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    currentIndex: ["general", "cloud", "whitelist", "notifications", "sweep", "integrations", "updates", "about"].indexOf(settingsController.currentSection)

                    // General
                    ColumnLayout {
                        Text { text: "General Configuration"; color: "#8B95A8" }
                        Text { text: JSON.stringify(settingsController.generalConfig); color: "#E0E4EA"; font.pixelSize: 11; wrapMode: Text.WordWrap }
                    }

                    // Cloud
                    ColumnLayout {
                        Text { text: "Cloud Configuration"; color: "#8B95A8" }
                        Text { text: JSON.stringify(settingsController.cloudConfig); color: "#E0E4EA"; font.pixelSize: 11; wrapMode: Text.WordWrap }
                    }

                    // Whitelist
                    ColumnLayout {
                        Text { text: "Whitelisted Entries"; color: "#8B95A8" }
                        Text { text: JSON.stringify(settingsController.whitelist); color: "#E0E4EA"; font.pixelSize: 11; wrapMode: Text.WordWrap }
                    }

                    // Notifications
                    ColumnLayout {
                        Text { text: "Notification Settings"; color: "#8B95A8" }
                        Text { text: JSON.stringify(settingsController.notificationsConfig); color: "#E0E4EA"; font.pixelSize: 11; wrapMode: Text.WordWrap }
                    }

                    // Sweep
                    ColumnLayout {
                        Text { text: "Sweep Schedule"; color: "#8B95A8" }
                        Text { text: JSON.stringify(settingsController.sweepConfig); color: "#E0E4EA"; font.pixelSize: 11; wrapMode: Text.WordWrap }
                    }

                    // Integrations
                    ColumnLayout {
                        Text { text: "Integration Settings"; color: "#8B95A8" }
                        Text { text: JSON.stringify(settingsController.integrationsConfig); color: "#E0E4EA"; font.pixelSize: 11; wrapMode: Text.WordWrap }
                    }

                    // Updates
                    ColumnLayout {
                        spacing: 12
                        Text { text: "Software Updates"; color: "#8B95A8" }
                        RowLayout {
                            Button { text: "Check for Updates"; onClicked: settingsController.checkUpdates() }
                            Button { text: "Install Update"; onClicked: settingsController.installUpdate() }
                            Button { text: "Export Diagnostics"; onClicked: settingsController.exportDiagnostics("grypht_diagnostics.zip") }
                        }
                        Text { text: "Current: " + settingsController.updateStatus.current_version; color: "#E0E4EA" }
                        Text { text: "Latest: " + settingsController.updateStatus.latest_version; color: "#8B95A8" }
                        Text { text: "Update available: " + settingsController.updateStatus.update_available; color: settingsController.updateStatus.update_available ? "#FFD600" : "#5A6377" }
                    }

                    // About
                    ColumnLayout {
                        spacing: 8
                        Text { text: "Grypht Cognitive Security"; color: "#E0E4EA"; font.pixelSize: 18; font.bold: true }
                        Text { text: "Version 0.1.0"; color: "#8B95A8" }
                        Item { height: 12 }
                        Text { text: "System Information"; color: "#E0E4EA"; font.bold: true }
                        Text { text: "Host: " + settingsController.systemInfo.host; color: "#8B95A8" }
                        Text { text: "OS: " + settingsController.systemInfo.operating_system; color: "#8B95A8" }
                        Text { text: "Kernel: " + settingsController.systemInfo.kernel; color: "#8B95A8" }
                        Text { text: "Probe ID: " + settingsController.systemInfo.probe_id; color: "#8B95A8" }
                    }
                }
            }
        }
    }
}
