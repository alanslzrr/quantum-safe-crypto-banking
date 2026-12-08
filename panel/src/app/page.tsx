import { loadQBankData } from "@/lib/qbank-data";
import { Dashboard } from "@/components/dashboard/dashboard";

export default function HomePage() {
  const data = loadQBankData();
  return <Dashboard data={data} />;
}
