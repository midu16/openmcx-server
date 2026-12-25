#
# OpenMCS Licence Information : AGPL-3.0-or-later
#
# Jenkins controller for the lab runs: Jenkins LTS with the plugins of plugins.txt.
# Configuration is in casc.yaml (Configuration as Code); nothing is set up by hand.

FROM jenkins/jenkins:2.580.3-lts-jdk21@sha256:161ec15b027ea80911256552191034bf2aaede1aa39dd06ca1fef60d9b585be5

COPY plugins.txt /usr/share/jenkins/ref/plugins.txt
RUN jenkins-plugin-cli --plugin-file /usr/share/jenkins/ref/plugins.txt

ENV JAVA_OPTS="-Djenkins.install.runSetupWizard=false -Xmx1g" \
    CASC_JENKINS_CONFIG=/casc/casc.yaml
