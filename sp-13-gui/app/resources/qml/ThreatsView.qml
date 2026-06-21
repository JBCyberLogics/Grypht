import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15

Rectangle {
    color: "#0A0E17"

    RowLayout {
        anchors.fill: parent
        anchors.margins: 24
        spacing: 16

        // Threat List (left 60%)
        ColumnLayout {
            Layout.fillWidth: true
            Layout.preferredWidth: parent.width * 0.6
            spacing: 12

            // Filters
            RowLayout {
                Layout.fillWidth: true
                TextField {
                    Layout.fillWidth: true
                    placeholderText: "Search threats..."
                    onTextChanged: threatController.setSearchQuery(text)
                    color: "#E0E4EA"; placeholderTextColor: "#5A6377"
                    background: Rectangle { color: "#11161D"; radius: 6 }
                }
                ComboBox {
                    model: ["", "critical", "high", "medium", "low"]
                    onCurrentTextChanged: threatController.setSeverityFilter(currentText)
                    background: Rectangle { color: "#11161D"; radius: 6 }
                }
            }

            // Stats bar
            RowLayout {
                Layout.fillWidth: true
                Text { text: "Total: " + threatController.threatStats.total; color: "#8B95A8" }
                Text { text: "Critical: " + threatController.threatStats.critical; color: "#FF5252" }
                Text { text: "High: " + threatController.threatStats.high; color: "#FF9800" }
                Text { text: "Medium: " + threatController.threatStats.medium; color: "#FFD600" }
                Text { text: "Low: " + threatController.threatStats.low; color: "#448AFF" }
            }

            // Threat List
            ListView {
                Layout.fillWidth: true
                Layout.fillHeight: true
                model: threatController.threats
                clip: true
                delegate: Rectangle {
                    width: parent.width; height: 48
                    color: mouse.containsMouse ? "#1A1F2B" : "#11161D"
                    radius: 6

                    MouseArea {
                        id: mouse
                        anchors.fill: parent
                        hoverEnabled: true
                        onClicked: threatController.showThreatDetail(modelData.threat_id)
                    }

                    RowLayout {
                        anchors.fill: parent; anchors.margins: 12
                        Text { text: modelData.severity; color: "#FF5252"; font.pixelSize: 11; font.bold: true }
                        Text { text: modelData.threat_id; color: "#8B95A8"; font.pixelSize: 11 }
                        Text { text: modelData.classification; color: "#E0E4EA"; font.pixelSize: 11; Layout.fillWidth: true }
                        Text { text: modelData.timestamp; color: "#5A6377"; font.pixelSize: 11 }
                    }
                }
            }

            // Pagination
            RowLayout {
                Layout.fillWidth: true
                Button { text: "<"; onClicked: threatController.loadPage(threatController.currentPage - 1) }
                Text { text: "Page " + (threatController.currentPage + 1) + " of " + Math.max(threatController.totalPages, 1); color: "#E0E4EA" }
                Button { text: ">"; onClicked: threatController.loadPage(threatController.currentPage + 1) }
            }
        }

        // Threat Detail Panel (right 40%)
        Rectangle {
            Layout.fillHeight: true
            Layout.preferredWidth: parent.width * 0.4
            color: "#11161D"
            radius: 12
            visible: threatController.threatDetail !== undefined && Object.keys(threatController.threatDetail).length > 0

            ColumnLayout {
                anchors.fill: parent; anchors.margins: 16
                Text { text: "Threat Detail"; color: "#E0E4EA"; font.pixelSize: 16; font.bold: true }
                Text { text: "ID: " + threatController.threatDetail.threat_id; color: "#8B95A8" }
                Text { text: "Severity: " + threatController.threatDetail.severity; color: "#FF5252" }
                Text { text: "Classification: " + threatController.threatDetail.classification; color: "#E0E4EA" }
                Text { text: "File: " + threatController.threatDetail.file_path; color: "#E0E4EA" }
                Text { text: "Fusion Score: " + threatController.threatDetail.fusion_score; color: "#FFD600" }
                Text { text: "AI Score: " + threatController.threatDetail.static_ai_score; color: "#448AFF" }
                Text { text: "ESCA Score: " + threatController.threatDetail.esca_score; color: "#448AFF" }
                Text { text: "Behavioral: " + threatController.threatDetail.behavioral_score; color: "#448AFF" }
                Text { text: "Status: " + threatController.threatDetail.status; color: "#00E676" }
                Item { Layout.fillHeight: true }
            }
        }
    }
}
