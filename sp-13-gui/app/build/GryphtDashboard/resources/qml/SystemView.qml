import QtQuick 2.15
import QtQuick.Controls 2.15
import QtQuick.Layouts 1.15
import QtCharts 2.15

Rectangle {
    color: "#0A0E17"

    ScrollView {
        anchors.fill: parent
        anchors.margins: 24
        clip: true

        ColumnLayout {
            width: parent.width
            spacing: 24

            // Resource Graphs
            Text { text: "System Resources"; color: "#E0E4EA"; font.pixelSize: 16; font.bold: true }

            GridLayout {
                columns: 2
                columnSpacing: 16
                rowSpacing: 16
                Layout.fillWidth: true

                Rectangle {
                    Layout.fillWidth: true; height: 200; color: "#11161D"; radius: 12
                    border.color: "#1A1F2B"
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 12
                        Text { text: "CPU Overhead"; color: "#8B95A8"; font.pixelSize: 12 }
                        ChartView {
                            Layout.fillWidth: true; Layout.fillHeight: true
                            backgroundColor: "transparent"
                            legend.visible: false
                            LineSeries {
                                color: "#00E676"
                                XYPoint { x: 0; y: 0 }
                                XYPoint { x: 1; y: 5 }
                            }
                        }
                    }
                }

                Rectangle {
                    Layout.fillWidth: true; height: 200; color: "#11161D"; radius: 12
                    border.color: "#1A1F2B"
                    ColumnLayout {
                        anchors.fill: parent; anchors.margins: 12
                        Text { text: "Memory Usage"; color: "#8B95A8"; font.pixelSize: 12 }
                        ChartView {
                            Layout.fillWidth: true; Layout.fillHeight: true
                            backgroundColor: "transparent"
                            legend.visible: false
                            LineSeries {
                                color: "#448AFF"
                                XYPoint { x: 0; y: 0 }
                                XYPoint { x: 1; y: 512 }
                            }
                        }
                    }
                }
            }

            // Sweep Controls
            Text { text: "Sweep Controls"; color: "#E0E4EA"; font.pixelSize: 16; font.bold: true }
            Rectangle {
                Layout.fillWidth: true; height: 80; color: "#11161D"; radius: 12
                RowLayout {
                    anchors.fill: parent; anchors.margins: 16
                    Button { text: "Quick Sweep"; onClicked: busClient.startSweep(false) }
                    Button { text: "Full Sweep"; onClicked: busClient.startSweep(true) }
                    Button { text: "Stop"; onClicked: busClient.stopSweep() }
                    Item { Layout.fillWidth: true }
                    Column {
                        Text { text: "Status: " + systemController.sweepStatus.active; color: "#E0E4EA" }
                        Text { text: "Progress: " + systemController.sweepStatus.progress_percent + "%"; color: "#8B95A8" }
                    }
                }
            }

            // Active uVMs
            Text { text: "Active Micro-VMs"; color: "#E0E4EA"; font.pixelSize: 16; font.bold: true }
            Repeater {
                model: systemController.activeUvms
                Rectangle {
                    height: 48; color: "#11161D"; radius: 6
                    RowLayout {
                        anchors.fill: parent; anchors.margins: 12
                        Text { text: modelData.process_name || "uVM"; color: "#E0E4EA" }
                        Item { Layout.fillWidth: true }
                        Text { text: "Score: " + (modelData.fusion_score || "—"); color: "#FFD600" }
                        Text { text: modelData.verdict || "running"; color: "#FF9800" }
                    }
                }
            }
        }
    }
}
