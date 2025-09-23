// src/pages/Landing.jsx
import { Link } from "react-router-dom";
import { motion } from "framer-motion";
import {
  ShieldCheck,
  Radar,
  FileText,
  Activity,
  ArrowRight,
  Sparkles,
  Linkedin,
  Github,
  Globe,
} from "lucide-react";

const fadeIn = {
  initial: { opacity: 0, y: 30 },
  whileInView: { opacity: 1, y: 0 },
  viewport: { once: true },
  transition: { duration: 0.6, ease: "easeOut" },
};

export default function Landing() {
  const team = [
    {
      name: "Siam Dewan",
      role: "Security Researcher",
      img: "/team1.jpg",
      linkedin: "https://www.linkedin.com/in/xiamsec/",
      github: "https://github.com/xiamsec",
      website: "https://xiamsec.vercel.app/",
    },
    {
      name: "Anik Chandra Das",
      role: "Web Developer",
      img: "/team2.jpg",
      linkedin: "https://www.linkedin.com/in/anikdas29/",
      github: "https://github.com/anikdas29",
      website: "https://anik.epizy.com/?i=1",
    },
    {
      name: "Yasin Arafat Ador",
      role: "Security Researcher",
      img: "/team3.jpg",
      linkedin: "https://www.linkedin.com/in/blackhydra443/",
      github: "https://github.com/risingstar8788",
      website: "https://blackhydra.netlify.app/",
    },
  ];

  return (
    <div className="relative overflow-hidden">
      {/* Background Gradient */}
      <div className="pointer-events-none absolute inset-0 -z-10 overflow-hidden">
        <div className="absolute -top-28 -left-28 h-[22rem] w-[22rem] rounded-full bg-cyan-400/20 blur-3xl animate-pulse" />
        <div className="absolute top-20 -right-24 h-[24rem] w-[24rem] rounded-full bg-indigo-400/20 blur-3xl animate-pulse" />
        <div className="absolute bottom-10 left-1/2 h-72 w-72 -translate-x-1/2 rounded-full bg-teal-300/20 blur-3xl animate-pulse" />
      </div>

      {/* HEADER */}
      <header className="sticky top-0 z-50 bg-white/60 backdrop-blur-lg border-b border-white/40 shadow-sm">
        <div className="max-w-6xl mx-auto flex justify-between items-center px-5 py-3">
          <h1 className="text-xl font-extrabold text-primary">SecureScan</h1>
          <nav className="hidden md:flex gap-6 text-sm font-medium text-slate-700">
            <a href="#features" className="hover:text-primary transition-colors">
              Features
            </a>
            <a href="#scan" className="hover:text-primary transition-colors">
              Live Scan
            </a>
            <a href="#team" className="hover:text-primary transition-colors">
              Our Team
            </a>
            <a href="#contact" className="hover:text-primary transition-colors">
              Contact
            </a>
          </nav>
          <Link
            to="/login"
            className="rounded-lg bg-accent px-4 py-2 text-white font-semibold shadow-md hover:shadow-lg hover:scale-105 transition-transform"
          >
            Login
          </Link>
        </div>
      </header>

      {/* HERO */}
      <section className="max-w-6xl mx-auto px-5 pt-20 md:pt-28 text-center min-h-[80vh] flex flex-col items-center justify-center">
        <motion.div {...fadeIn}>
          <div className="inline-flex items-center gap-2 rounded-full border border-white/30 bg-white/70 px-3 py-1 backdrop-blur-md text-sm text-gray-700 hover:scale-105 transition-transform">
            <Sparkles className="h-4 w-4" />
            <span>Next-Gen Vulnerability Scanner</span>
          </div>
          <h1 className="mt-6 text-4xl md:text-6xl font-extrabold tracking-tight text-primary leading-tight">
            Scan Smarter. Stay Safer.
          </h1>
          <p className="mx-auto mt-4 max-w-2xl text-lg text-slate-600">
            Real-time detection, rich PDF reports, and enterprise-grade security
            — all in one platform.
          </p>

          <div className="mt-8 flex flex-wrap justify-center gap-4">
            <Link
              to="/register"
              className="inline-flex items-center gap-2 rounded-xl bg-accent px-6 py-3 font-semibold text-white shadow-lg transition-transform hover:scale-110 hover:shadow-xl"
            >
              Get Started <ArrowRight className="h-4 w-4" />
            </Link>
            <a
              href="#features"
              className="inline-flex items-center gap-2 rounded-xl border border-cyan-400 bg-white/70 px-6 py-3 font-semibold text-primary backdrop-blur-md transition-transform hover:scale-105"
            >
              Explore Features
            </a>
          </div>
        </motion.div>
      </section>

      {/* REALTIME SCAN FEED */}
      <section
        id="scan"
        className="max-w-6xl mx-auto px-5 py-14 md:py-20 relative"
      >
        <motion.div
          {...fadeIn}
          className="rounded-2xl border border-white/40 bg-gradient-to-br from-cyan-500/10 to-indigo-500/10 p-6 shadow-xl backdrop-blur-lg hover:shadow-2xl transition-shadow"
        >
          <h2 className="text-2xl font-bold text-primary mb-6 text-center">
            Real-Time Scan Feed
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            {[
              {
                title: "Target",
                icon: <Radar className="h-5 w-5" />,
                content: "https://example.com",
              },
              {
                title: "Progress",
                icon: <Activity className="h-5 w-5" />,
                progress: 75,
              },
              {
                title: "Findings",
                icon: <FileText className="h-5 w-5" />,
                content: "3 High · 5 Medium · 7 Low",
              },
            ].map((item, i) => (
              <motion.div
                key={i}
                whileHover={{ scale: 1.07 }}
                transition={{ type: "spring", stiffness: 220, damping: 18 }}
                className="rounded-xl border border-white/20 bg-white/70 p-5 backdrop-blur-md shadow-md"
              >
                <div className="flex items-center gap-2 text-slate-700 font-medium">
                  {item.icon} {item.title}
                </div>
                {item.progress ? (
                  <div className="mt-3">
                    <div className="h-2 w-full rounded-full bg-slate-200 overflow-hidden">
                      <motion.div
                        initial={{ width: "0%" }}
                        animate={{ width: `${item.progress}%` }}
                        transition={{ duration: 2 }}
                        className="h-full bg-gradient-to-r from-cyan-400 to-indigo-400"
                      />
                    </div>
                    <p className="text-xs text-right mt-1 text-slate-600">
                      {item.progress}%
                    </p>
                  </div>
                ) : (
                  <p className="mt-2 text-sm text-slate-800">{item.content}</p>
                )}
              </motion.div>
            ))}
          </div>
        </motion.div>
      </section>

      {/* FEATURES */}
      <section
        id="features"
        className="max-w-6xl mx-auto px-5 py-16 md:py-24"
      >
        <motion.h2
          {...fadeIn}
          className="text-3xl font-bold text-center text-primary mb-12"
        >
          Powerful Features
        </motion.h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
          {[
            {
              icon: <ShieldCheck className="h-6 w-6" />,
              title: "Accurate Detection",
              desc: "Minimized false positives with curated payloads & smart detection.",
            },
            {
              icon: <Radar className="h-6 w-6" />,
              title: "Deep Scan",
              desc: "Authenticated crawling, rate-limit handling, and robust retries.",
            },
            {
              icon: <FileText className="h-6 w-6" />,
              title: "Professional Reports",
              desc: "CVE/CWE mapped PDFs with remediation & technical evidence.",
            },
          ].map((f, i) => (
            <motion.div
              key={i}
              whileHover={{ scale: 1.05 }}
              transition={{ type: "spring", stiffness: 180, damping: 15 }}
              className="rounded-2xl border border-white/40 bg-white/80 p-6 shadow-lg backdrop-blur-md hover:shadow-xl"
            >
              <div className="flex items-center gap-3 text-primary font-semibold">
                <span className="h-12 w-12 flex items-center justify-center rounded-xl bg-cyan-100">
                  {f.icon}
                </span>
                {f.title}
              </div>
              <p className="mt-3 text-slate-600">{f.desc}</p>
            </motion.div>
          ))}
        </div>
      </section>

      {/* TEAM */}
      <section id="team" className="max-w-6xl mx-auto px-5 py-20 md:py-28">
        <h2 className="text-3xl font-bold text-center text-primary mb-14">
          Meet Our Team
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
          {team.map((member, i) => (
            <motion.div
              key={i}
              whileHover={{ scale: 1.05 }}
              transition={{ type: "spring", stiffness: 200, damping: 18 }}
              className="relative group rounded-2xl overflow-hidden shadow-xl border border-white/40 bg-white/80 backdrop-blur-md"
            >
              <img
                src={member.img}
                alt={member.name}
                className="w-full h-64 object-cover transition-transform duration-500 group-hover:scale-110"
              />
              <div className="absolute inset-0 bg-black/70 opacity-0 group-hover:opacity-100 transition-opacity flex items-center justify-center gap-5">
                <a
                  href={member.linkedin}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="p-3 rounded-full bg-white hover:bg-cyan-500 hover:text-white transition-colors"
                >
                  <Linkedin className="h-5 w-5" />
                </a>
                <a
                  href={member.github}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="p-3 rounded-full bg-white hover:bg-gray-900 hover:text-white transition-colors"
                >
                  <Github className="h-5 w-5" />
                </a>
                <a
                  href={member.website}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="p-3 rounded-full bg-white hover:bg-indigo-600 hover:text-white transition-colors"
                >
                  <Globe className="h-5 w-5" />
                </a>
              </div>
              <div className="p-5 text-center">
                <h3 className="text-lg font-semibold text-primary">
                  {member.name}
                </h3>
                <p className="text-slate-600 text-sm">{member.role}</p>
              </div>
            </motion.div>
          ))}
        </div>
      </section>

      {/* FOOTER */}
      <footer
        id="contact"
        className="border-t border-white/40 bg-gradient-to-r from-cyan-50 to-indigo-50 backdrop-blur-md"
      >
        <div className="max-w-6xl mx-auto px-5 py-10 text-sm text-slate-600 grid grid-cols-1 md:grid-cols-3 gap-6">
          <div>
            <h4 className="font-semibold text-primary mb-3">SecureScan</h4>
            <p>
              Cutting-edge vulnerability detection with real-time insights and
              professional-grade reports.
            </p>
          </div>
          <div>
            <h4 className="font-semibold text-primary mb-3">Quick Links</h4>
            <ul className="space-y-2">
              <li>
                <a href="#features" className="hover:text-primary">
                  Features
                </a>
              </li>
              <li>
                <a href="#scan" className="hover:text-primary">
                  Live Scan
                </a>
              </li>
              <li>
                <a href="#team" className="hover:text-primary">
                  Team
                </a>
              </li>
            </ul>
          </div>
          <div>
            <h4 className="font-semibold text-primary mb-3">Contact</h4>
            <p>Email: support@securescan.io</p>
            <p>Phone: +880</p>
          </div>
        </div>
        <div className="border-t border-white/40 py-4 text-center text-xs text-slate-500">
          © {new Date().getFullYear()} SecureScan. All Rights Reserved.
        </div>
      </footer>
    </div>
  );
}
