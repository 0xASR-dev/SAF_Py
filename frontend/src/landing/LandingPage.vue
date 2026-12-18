<template>
  <SiteNav />
  <main id="top">
    <HeroCentred />
    <ScanTypes />
    <StatementMoment />
    <LogAnalysis />
    <FaqSection />
    <SetupSplit />
  </main>
  <SiteFooter />
</template>

<script setup>
import SiteNav from './components/SiteNav.vue'
import HeroCentred from './components/HeroCentred.vue'
import ScanTypes from './components/ScanTypes.vue'
import LogAnalysis from './components/LogAnalysis.vue'
import StatementMoment from './components/StatementMoment.vue'
import SetupSplit from './components/SetupSplit.vue'
import FaqSection from './components/FaqSection.vue'
import SiteFooter from './components/SiteFooter.vue'
</script>
