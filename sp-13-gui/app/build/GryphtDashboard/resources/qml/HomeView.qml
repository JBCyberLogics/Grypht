import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    color: "#0A0E17"

    ScrollView {
        anchors.fill: parent
        anchors.margins: 24
        clip: true

        ColumnLayout {
            width: parent.width
            spacing: 24

            // Status Banner
            Rectangle {
                Layout.fillWidth: true
                height: 80
                radius: 12
                color: systemController.cspVerified ? "#003D1A" : "#3D1A00"
                border.color: systemController.cspVerified ? "#00E676" : "#FF9800"

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 20
                    anchors.rightMargin: 20
                    spacing: 16

                    Rectangle {
                        width: 12; height: 12; radius: 6
                        color: systemController.cspVerified ? "#00E676" : "#FF9800"
                    }
                    Column {
                        Layout.fillWidth: true
                        Text {
                            text: systemController.protectionStatus
                            color: "#E0E4EA"
                            font.pixelSize: 20; font.bold: true
                        }
                        Text {
                            text: systemController.cspVerified ? "All Engines Active" : "Limited Protection"
                            color: "#8B95A8"
                            font.pixelSize: 13
                        }
                    }
                }
            }

            // Metric Cards Grid
            GridLayout {
                columns: 4
                columnSpacing: 16
                rowSpacing: 16
                Layout.fillWidth: true

                MetricCard { title: "THREATS TODAY"; value: systemController.threatsToday.toString(); accentColor: "#FF5252" }
                MetricCard { title: "uVMs DESTROYED"; value: systemController.uvmsDestroyed.toString(); accentColor: "#FF9800" }
                MetricCard { title: "FILES PROTECTED"; value: systemController.filesProtected.toString(); accentColor: "#448AFF" }
                MetricCard { title: "CPU OVERHEAD"; value: systemController.cpuOverhead.toFixed(1) + "%"; accentColor: "#00E676" }
                MetricCard { title: "RAM USAGE"; value: systemController.ramUsageMB.toFixed(0) + " MB"; accentColor: "#00E676" }
                MetricCard { title: "MUTATIONS TODAY"; value: systemController.mutationsToday.toString(); accentColor: "#FFD600" }
                MetricCard {
                    title: "DECEPTION MESH"
                    value: systemController.deceptionStatus.active ? "● ACTIVE" : "○ INACTIVE"
                    accentColor: systemController.deceptionStatus.active ? "#00E676" : "#8B95A8"
                }
                MetricCard { title: "UPTIME"; value: systemController.uptime; accentColor: "#8B95A8" }
            }

            // Recent Events
            Text {
                text: "Recent Events"
                color: "#E0E4EA"
                font.pixelSize: 16; font.bold: true
            }
            Repeater {
                model: systemController.recentEvents
                Rectangle {
                    height: 36
                    color: "#11161D"
                    radius: 6
                    RowLayout {
                        anchors.fill: parent; anchors.margins: 12
                        Text { text: modelData.timestamp; color: "#5A6377"; font.pixelSize: 11 }
                        Text { text: modelData.severity; color: "#FF5252"; font.pixelSize: 11 }
                        Text { text: modelData.classification; color: "#E0E4EA"; font.pixelSize: 11; Layout.fillWidth: true }
                    }
                }
            }
        }
    }
}
