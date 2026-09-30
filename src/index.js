import { createRoot } from '@wordpress/element';
import App from './App';
import './index.scss';

// Extension registry for Pro plugin integration
import {
    registerRoute,
    registerSection,
    getRegisteredRoutes,
    getSection,
    getSections,
} from './utils/extensions';

// Shared components for Pro plugin to use
import Card from './components/Card';
import DataTable from './components/DataTable';
import StatusBadge from './components/StatusBadge';
import Modal from './components/Modal';
import Toggle from './components/Toggle';
import Chart from './components/Chart';
import Skeleton from './components/Skeleton';
import ProgressBar from './components/ProgressBar';
import DiffView from './components/DiffView';
import WhoisModal from './components/WhoisModal';
import { ProBadge, ProUpgrade } from './components/ProBadge';
import ProGate from './components/ProGate';
import { showToast } from './components/Toast';

// Shared hooks for Pro plugin to use
import useApi from './hooks/useApi';
import useSettings from './hooks/useSettings';
import usePolling from './hooks/usePolling';

// Lucide icons shared with Pro plugin
import {
    LayoutDashboard, Shield, Zap, KeyRound, Lock,
    FileSearch, Database, Bug, Activity, ScrollText,
    FileText, Settings, AlertTriangle, CheckCircle, XCircle,
    Search, Download, Upload, Plus, Trash2, Eye, EyeOff,
    RefreshCw, Play, Pause, Globe, Users, Package, Monitor,
    Clock, Hash, Filter, ChevronLeft, ChevronRight, Info,
    ArrowUpDown, MoreHorizontal, ExternalLink, Copy, X,
    CircleCheck, CircleX, FileWarning, Check,
} from 'lucide-react';

// Expose extension registry on window for Pro plugin
window.f12SecurityExtensions = {
    registerRoute,
    registerSection,
    getRegisteredRoutes,
    getSection,
    getSections,
};

// Expose shared components on window for Pro plugin
window.f12SecurityComponents = {
    Card,
    DataTable,
    StatusBadge,
    Modal,
    Toggle,
    Chart,
    Skeleton,
    ProgressBar,
    DiffView,
    WhoisModal,
    ProBadge,
    ProUpgrade,
    ProGate,
    showToast,
};

// Expose shared hooks on window for Pro plugin
window.f12SecurityHooks = {
    useApi,
    useSettings,
    usePolling,
};

// Expose Lucide icons on window for Pro plugin
window.f12SecurityIcons = {
    LayoutDashboard, Shield, Zap, KeyRound, Lock,
    FileSearch, Database, Bug, Activity, ScrollText,
    FileText, Settings, AlertTriangle, CheckCircle, XCircle,
    Search, Download, Upload, Plus, Trash2, Eye, EyeOff,
    RefreshCw, Play, Pause, Globe, Users, Package, Monitor,
    Clock, Hash, Filter, ChevronLeft, ChevronRight, Info,
    ArrowUpDown, MoreHorizontal, ExternalLink, Copy, X,
    CircleCheck, CircleX, FileWarning, Check,
};

document.addEventListener('DOMContentLoaded', () => {
    const container = document.getElementById('f12-security-app');
    if (container) {
        const root = createRoot(container);
        root.render(<App />);
    }
});
